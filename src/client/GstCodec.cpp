// SPDX-FileCopyrightText: 2019 Niels Ole Salscheider <ole@salscheider.org>
// SPDX-FileCopyrightText: 2025 Linus Jahn <lnj@kaidan.im>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#include "GstCodec.h"

#include "StringLiterals.h"

#include <functional>
#include <unordered_map>

#include <QDebug>
#include <QMutex>

namespace QXmpp::Private {

// See https://www.iana.org/assignments/rtp-parameters/rtp-parameters.xhtml
// Use e.g. gst-inspect-1.0 x264enc to find good encoder settings for live streaming.

static QList<GstCodec> videoCodecs()
{
    return {
        {
            .pt = 100,
            .name = u"H264"_s,
            .channels = 1,
            .clockrate = 90000,
            // Some encoders provide the parameter sets only out of band, so send them with each keyframe.
            .gstPay = "rtph264pay config-interval=-1"_L1,
            .gstDepay = "rtph264depay"_L1,
            .gstEnc = "x264enc tune=zerolatency speed-preset=veryfast byte-stream=true bitrate=512"_L1,
            .gstDec = "avdec_h264"_L1,
            // The keyframe interval is set because the defaults of some encoders are very long and
            // lost keyframes are not requested again.
            .hardwareEncoders = {
                // macOS
                "vtenc_h264 realtime=true allow-frame-reordering=false bitrate=512 max-keyframe-interval=60"_L1,
                // Linux (Intel, AMD)
                "vah264enc rate-control=cbr bitrate=512 key-int-max=60"_L1,
                "vah264lpenc rate-control=cbr bitrate=512 key-int-max=60"_L1,
                // Linux and Windows (NVIDIA)
                "nvh264enc tune=ultra-low-latency zerolatency=true rc-mode=cbr bitrate=512 gop-size=60"_L1,
                // Windows (Intel, AMD, others)
                "qsvh264enc low-latency=true rate-control=cbr bitrate=512 gop-size=60"_L1,
                "amfh264enc usage=ultra-low-latency rate-control=cbr bitrate=512 gop-size=60"_L1,
                "mfh264enc low-latency=true rc-mode=cbr bitrate=512 gop-size=60"_L1,
            },
            .hardwareDecoders = { "vtdec"_L1, "vah264dec"_L1, "d3d11h264dec"_L1, "nvh264dec"_L1 },
            .gstParse = "h264parse"_L1,
        },
        { .pt = 99, .name = u"VP8"_s, .channels = 1, .clockrate = 90000, .gstPay = "rtpvp8pay"_L1, .gstDepay = "rtpvp8depay"_L1, .gstEnc = "vp8enc deadline=20000 target-bitrate=512000"_L1, .gstDec = "vp8dec"_L1, .hardwareDecoders = { "vavp8dec"_L1, "d3d11vp8dec"_L1, "nvvp8dec"_L1 } },
        // vp9enc and x265enc seem to be very slow. Give them a lower priority for now.
        { .pt = 102, .name = u"HEVC"_s, .channels = 1, .clockrate = 90000, .gstPay = "rtph265pay config-interval=-1"_L1, .gstDepay = "rtph265depay"_L1, .gstEnc = "x265enc tune=zerolatency speed-preset=veryfast bitrate=512"_L1, .gstDec = "avdec_h265"_L1 },
        { .pt = 101, .name = u"VP9"_s, .channels = 1, .clockrate = 90000, .gstPay = "rtpvp9pay"_L1, .gstDepay = "rtpvp9depay"_L1, .gstEnc = "vp9enc deadline=20000 target-bitrate=512000"_L1, .gstDec = "vp9dec"_L1, .hardwareDecoders = { "vavp9dec"_L1, "d3d11vp9dec"_L1, "nvvp9dec"_L1 }, .gstParse = "vp9parse"_L1 },
    };
}

static QList<GstCodec> audioCodecs()
{
    return {
        { .pt = 111, .name = u"opus"_s, .channels = 2, .clockrate = 48000, .gstPay = "rtpopuspay"_L1, .gstDepay = "rtpopusdepay"_L1, .gstEnc = "opusenc inband-fec=true frame-size=40"_L1, .gstDec = "opusdec"_L1 },
        { .pt = 112, .name = u"opus"_s, .channels = 1, .clockrate = 48000, .gstPay = "rtpopuspay"_L1, .gstDepay = "rtpopusdepay"_L1, .gstEnc = "opusenc inband-fec=true frame-size=40"_L1, .gstDec = "opusdec"_L1 },
        { .pt = 96, .name = u"speex"_s, .channels = 1, .clockrate = 48000, .gstPay = "rtpspeexpay"_L1, .gstDepay = "rtpspeexdepay"_L1, .gstEnc = "speexenc"_L1, .gstDec = "speexdec"_L1 },
        { .pt = 97, .name = u"speex"_s, .channels = 1, .clockrate = 44100, .gstPay = "rtpspeexpay"_L1, .gstDepay = "rtpspeexdepay"_L1, .gstEnc = "speexenc"_L1, .gstDec = "speexdec"_L1 },
        { .pt = 100, .name = u"mpeg4-generic"_s, .channels = 2, .clockrate = 48000, .gstPay = "rtpmp4apay"_L1, .gstDepay = "rtpmp4adepay"_L1, .gstEnc = "avenc_aac"_L1, .gstDec = "avdec_aac"_L1 },
        { .pt = 101, .name = u"mpeg4-generic"_s, .channels = 2, .clockrate = 44100, .gstPay = "rtpmp4apay"_L1, .gstDepay = "rtpmp4adepay"_L1, .gstEnc = "avenc_aac"_L1, .gstDec = "avdec_aac"_L1 },
        { .pt = 102, .name = u"mpeg4-generic"_s, .channels = 1, .clockrate = 48000, .gstPay = "rtpmp4apay"_L1, .gstDepay = "rtpmp4adepay"_L1, .gstEnc = "avenc_aac"_L1, .gstDec = "avdec_aac"_L1 },
        { .pt = 103, .name = u"mpeg4-generic"_s, .channels = 1, .clockrate = 44100, .gstPay = "rtpmp4apay"_L1, .gstDepay = "rtpmp4adepay"_L1, .gstEnc = "avenc_aac"_L1, .gstDec = "avdec_aac"_L1 },
        { .pt = 8, .name = u"PCMA"_s, .channels = 1, .clockrate = 8000, .gstPay = "rtppcmapay"_L1, .gstDepay = "rtppcmadepay"_L1, .gstEnc = "alawenc"_L1, .gstDec = "alawdec"_L1 },
        { .pt = 0, .name = u"PCMU"_s, .channels = 1, .clockrate = 8000, .gstPay = "rtppcmupay"_L1, .gstDepay = "rtppcmudepay"_L1, .gstEnc = "mulawenc"_L1, .gstDec = "mulawdec"_L1 },
    };
}

static QList<GstCodec> filterSupported(QList<GstCodec> codecs)
{
    codecs.removeIf(std::not_fn(&GstCodec::isSupported));
    return codecs;
}

QList<GstCodec> supportedVideoCodecs()
{
    return filterSupported(videoCodecs());
}

QList<GstCodec> supportedAudioCodecs()
{
    return filterSupported(audioCodecs());
}

// Runs the elements until the end and checks that at least one frame arrived at the fakesink "sink".
static bool runTestPipeline(const QString &description)
{
    GstElementPtr pipeline = gst_pipeline_new(nullptr);
    auto *bin = createBin(description);
    if (!bin) {
        return false;
    }
    gst_bin_add(GST_BIN(pipeline.get()), bin);
    gst_element_set_state(pipeline, GST_STATE_PLAYING);

    GstBusPtr bus = gst_element_get_bus(pipeline);
    GstMessagePtr message = gst_bus_timed_pop_filtered(bus, 3 * GST_SECOND, GstMessageType(GST_MESSAGE_EOS | GST_MESSAGE_ERROR));
    GstSamplePtr sample;
    if (message && GST_MESSAGE_TYPE(message.get()) == GST_MESSAGE_EOS) {
        GstElementPtr sink = gst_bin_get_by_name(GST_BIN(bin), "sink");
        g_object_get(sink.get(), "last-sample", sample.reassignRef(), nullptr);
    }
    gst_element_set_state(pipeline, GST_STATE_NULL);
    return sample;
}

// Drivers often advertise codecs that do not work (completely), so hardware elements are only used
// after they have processed a few frames. The test pipeline is only run once per element.
static bool isWorkingHardware(const QString &element, const QString &testPipeline)
{
    const auto name = element.section(u' ', 0, 0);

    // e.g. mfh264enc is a software encoder if there is no hardware encoder
    GstElementFactoryPtr factory = gst_element_factory_find(name.toUtf8().constData());
    if (!factory || !strstr(gst_element_factory_get_metadata(factory, GST_ELEMENT_METADATA_KLASS), "Hardware")) {
        return false;
    }

    static QMutex mutex;
    static std::unordered_map<QString, bool> results;

    QMutexLocker locker(&mutex);
    auto [itr, inserted] = results.try_emplace(name, false);
    if (inserted) {
        itr->second = runTestPipeline(testPipeline);
        if (!itr->second) {
            qWarning() << "QXmppCall: Not using" << name << "because it does not work";
        }
    }
    return itr->second;
}

// Whether the decoder supports the profile, resolution etc.
static bool acceptsCaps(QLatin1String decoder, GstCaps *caps)
{
    GstElementFactoryPtr factory = gst_element_factory_find(decoder.data());
    if (!factory || !caps) {
        return factory;
    }
    // The parser in front of the decoder can convert these.
    GstCapsPtr requiredCaps = gst_caps_copy(caps);
    gst_structure_remove_fields(gst_caps_get_structure(requiredCaps, 0), "stream-format", "alignment", "codec_data", nullptr);
    return gst_element_factory_can_sink_any_caps(factory, requiredCaps);
}

static const auto TEST_SOURCE = u"videotestsrc num-buffers=10 ! capsfilter caps=video/x-raw,format=I420,width=640,height=480,framerate=30/1 ! videoconvert ! "_s;
static const auto TEST_SINK = u" ! fakesink name=sink"_s;

bool GstCodec::isSupported() const
{
    // The hardware elements are only tested if they are needed.
    return isElementAvailable(gstPay) &&
        isElementAvailable(gstDepay) &&
        (isElementAvailable(gstEnc) || !encoder().isEmpty()) &&
        (isElementAvailable(gstDec) || !decoder().isEmpty());
}

QString GstCodec::encoder() const
{
    for (const auto &encoder : hardwareEncoders) {
        if (isWorkingHardware(encoder, TEST_SOURCE + encoder + TEST_SINK)) {
            return encoder;
        }
    }
    return isElementAvailable(gstEnc) ? QString(gstEnc) : QString();
}

QString GstCodec::decoder(GstCaps *caps) const
{
    for (const auto &decoder : hardwareDecoders) {
        // The decoded frames must also be accessible outside of the GPU.
        if (acceptsCaps(decoder, caps) &&
            isWorkingHardware(decoder, TEST_SOURCE + encoder() + u" ! " + parser() + u" ! " + decoder + u" ! videoconvert ! capsfilter caps=video/x-raw,format=I420" + TEST_SINK)) {
            return parser() + u" ! " + decoder;
        }
    }
    return isElementAvailable(gstDec) ? parser() + u" ! " + gstDec : QString();
}

QString GstCodec::depayloader() const
{
    return gstDepay + u" ! " + parser();
}

QString GstCodec::parser() const
{
    // Software decoders also work without the parser.
    return isElementAvailable(gstParse) ? QString(gstParse) : u"identity"_s;
}

}  // namespace QXmpp::Private

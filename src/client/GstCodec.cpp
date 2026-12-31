// SPDX-FileCopyrightText: 2019 Niels Ole Salscheider <ole@salscheider.org>
// SPDX-FileCopyrightText: 2025 Linus Jahn <lnj@kaidan.im>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#include "GstCodec.h"

#include "GstWrapper.h"
#include "StringLiterals.h"

#include <functional>

namespace QXmpp::Private {

// See https://www.iana.org/assignments/rtp-parameters/rtp-parameters.xhtml
// Use e.g. gst-inspect-1.0 x264enc to find good encoder settings for live streaming.

static QList<GstCodec> videoCodecs()
{
    return {
        { .pt = 100, .name = u"H264"_s, .channels = 1, .clockrate = 90000, .gstPay = "rtph264pay"_L1, .gstDepay = "rtph264depay"_L1, .gstEnc = "x264enc tune=zerolatency speed-preset=veryfast byte-stream=true bitrate=512"_L1, .gstDec = "avdec_h264"_L1 },
        { .pt = 99, .name = u"VP8"_s, .channels = 1, .clockrate = 90000, .gstPay = "rtpvp8pay"_L1, .gstDepay = "rtpvp8depay"_L1, .gstEnc = "vp8enc deadline=20000 target-bitrate=512000"_L1, .gstDec = "vp8dec"_L1 },
        // vp9enc and x265enc seem to be very slow. Give them a lower priority for now.
        { .pt = 102, .name = u"HEVC"_s, .channels = 1, .clockrate = 90000, .gstPay = "rtph265pay"_L1, .gstDepay = "rtph265depay"_L1, .gstEnc = "x265enc tune=zerolatency speed-preset=veryfast bitrate=512"_L1, .gstDec = "avdec_h265"_L1 },
        { .pt = 101, .name = u"VP9"_s, .channels = 1, .clockrate = 90000, .gstPay = "rtpvp9pay"_L1, .gstDepay = "rtpvp9depay"_L1, .gstEnc = "vp9enc deadline=20000 target-bitrate=512000"_L1, .gstDec = "vp9dec"_L1 },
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

bool GstCodec::isSupported() const
{
    return isElementAvailable(gstPay) &&
        isElementAvailable(gstDepay) &&
        isElementAvailable(gstEnc) &&
        isElementAvailable(gstDec);
}

}  // namespace QXmpp::Private

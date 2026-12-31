// SPDX-FileCopyrightText: 2019 Niels Ole Salscheider <ole@salscheider.org>
// SPDX-FileCopyrightText: 2025 Linus Jahn <lnj@kaidan.im>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#include "QXmppCallStream.h"

#include "QXmppCallStream_p.h"
#include "QXmppCall_p.h"
#include "QXmppStun.h"

#include "GstWrapper.h"
#include "StringLiterals.h"

#include <cstring>
#include <gst/gst.h>
#include <memory>
#include <utility>

#include <QRandomGenerator>
#include <QSslCertificate>
#include <QUuid>

using namespace QXmpp::Private;

QXmppCallStreamPrivate::QXmppCallStreamPrivate(QXmppCallStream *parent, GstElement *pipeline_,
                                               GstElement *rtpBin_, QString media_, QString creator_,
                                               QString name_, int id_, bool useDtls_)
    : QObject(parent),
      q(parent),
      pipeline(pipeline_),
      rtpBin(rtpBin_),
      media(std::move(media_)),
      creator(std::move(creator_)),
      name(std::move(name_)),
      id(id_),
      useDtls(useDtls_)
{
    //
    // Flow chart (incoming data, with DTLS):
    //
    //  QXmppIceComponent    QXmppIceComponent
    //           ↓                  ↓
    //       appRtpSrc          appRtcpSrc
    //           │                  │
    // (DTLS-SRTP packets) (DTLS-SRTCP packets)
    //           ↓                  ↓
    // dtlsSrtpDecoder     dtlsSrtcpDecoder
    //           │                  │
    // RTP (plain, decrypted)  RTCP (plain)
    //           ↓                  ↓
    // →→→→→→ rtpbin (RTP session logic) →→→→→→
    //

    localSsrc = QRandomGenerator::global()->generate();

    iceReceiveBin = gst_bin_new(u"receive_%1"_s.arg(id).toLatin1().data());
    iceSendBin = gst_bin_new(u"send_%1"_s.arg(id).toLatin1().data());
    gst_bin_add_many(GST_BIN(pipeline), iceReceiveBin, iceSendBin, nullptr);

    GstPad *internalRtpRecvPad = gst_ghost_pad_new_no_target(nullptr, GST_PAD_SRC);
    GstPad *internalRtcpRecvPad = gst_ghost_pad_new_no_target(nullptr, GST_PAD_SRC);
    if (!gst_element_add_pad(iceReceiveBin, internalRtpRecvPad) ||
        !gst_element_add_pad(iceReceiveBin, internalRtcpRecvPad)) {
        qFatal("Failed to add ghost pads to receive bin");
    }

    GstPad *internalRtpPad = gst_ghost_pad_new_no_target(nullptr, GST_PAD_SINK);
    GstPad *internalRtcpPad = gst_ghost_pad_new_no_target(nullptr, GST_PAD_SINK);
    if (!gst_element_add_pad(iceSendBin, internalRtpPad) ||
        !gst_element_add_pad(iceSendBin, internalRtcpPad)) {
        qFatal("Failed to add pads to send bin");
    }

    /* Create DTLS SRTP elements */
    if (useDtls) {
        QString dtlsRtpId = QUuid::createUuid().toString(QUuid::WithoutBraces);
        QString dtlsRtcpId = QUuid::createUuid().toString(QUuid::WithoutBraces);

        dtlsSrtpDecoder = gst_element_factory_make("dtlssrtpdec", nullptr);
        dtlsSrtcpDecoder = gst_element_factory_make("dtlssrtpdec", nullptr);
        if (!dtlsSrtpDecoder || !dtlsSrtcpDecoder) {
            qFatal("Failed to create dtls srtp decoders");
        }

        g_object_set(dtlsSrtpDecoder, "async-handling", true, "connection-id", dtlsRtpId.toLatin1().data(), nullptr);
        g_object_set(dtlsSrtcpDecoder, "async-handling", true, "connection-id", dtlsRtcpId.toLatin1().data(), nullptr);

        // setting a certificate is not supported
        // assert that both factories use the same certificate automatically
        Q_ASSERT(QSslCertificate(getCharProperty(dtlsSrtpDecoder, "pem"_L1).get()) ==
                 QSslCertificate(getCharProperty(dtlsSrtcpDecoder, "pem"_L1).get()));

        /* Calculate the fingerprint to transmit to the remote party. */
        GCharPtr pem = getCharProperty(dtlsSrtpDecoder, "pem"_L1);
        QSslCertificate certificate(pem.get());
        ownCertificateDigest = certificate.digest(QCryptographicHash::Sha256);

        q->debug(u"DTLS-SRTP own certificate fingerprint: %1"_s.arg(QString::fromUtf8(ownCertificateDigest.toHex())));

        // peer certificate received
        for (auto *decoder : { dtlsSrtpDecoder, dtlsSrtcpDecoder }) {
            g_signal_connect_swapped(
                decoder, "notify::peer-pem", G_CALLBACK(+[](QXmppCallStreamPrivate *p, GParamSpec *, GstElement *decoder) {
                    const QSslCertificate certificate(getCharProperty(decoder, "peer-pem"_L1).get());
                    // called on a streaming thread
                    QMetaObject::invokeMethod(p, [p, digest = certificate.digest(QCryptographicHash::Sha256)] { p->onPeerCertificateReceived(digest); }, Qt::QueuedConnection);
                }),
                this);
        }

        g_signal_connect_swapped(
            dtlsSrtpDecoder, "notify::connection-state", G_CALLBACK(+[](QXmppCallStreamPrivate *p) {
                p->onDtlsConnectionStateChanged(GstDtlsConnectionState(getIntProperty(p->dtlsSrtpDecoder, "connection-state"_L1)));
            }),
            this);

        // Setup encoders
        dtlsSrtpEncoder = gst_element_factory_make("dtlssrtpenc", nullptr);
        dtlsSrtcpEncoder = gst_element_factory_make("dtlssrtpenc", nullptr);
        if (!dtlsSrtpEncoder || !dtlsSrtcpEncoder) {
            qFatal("Failed to create dtls srtp encoders");
        }

        g_object_set(dtlsSrtpEncoder, "async-handling", true, "connection-id", dtlsRtpId.toLatin1().data(), "is-client", false, nullptr);
        g_object_set(dtlsSrtcpEncoder, "async-handling", true, "connection-id", dtlsRtcpId.toLatin1().data(), "is-client", false, nullptr);

        if (!gst_bin_add(GST_BIN(iceReceiveBin), dtlsSrtpDecoder) ||
            !gst_bin_add(GST_BIN(iceReceiveBin), dtlsSrtcpDecoder) ||
            !gst_bin_add(GST_BIN(iceSendBin), dtlsSrtpEncoder) ||
            !gst_bin_add(GST_BIN(iceSendBin), dtlsSrtcpEncoder)) {
            qFatal("Failed to add dtls elements to corresponding bins");
        }
    }

    /* Create send/receive appsink/appsrc elements */
    connection = new QXmppIceConnection(parent);
    connection->addComponent(RTP_COMPONENT);
    connection->addComponent(RTCP_COMPONENT);

    sendRtp = gst_element_factory_make("appsink", nullptr);
    sendRtcp = gst_element_factory_make("appsink", nullptr);
    if (!sendRtp || !sendRtcp) {
        qFatal("Failed to create appsinks");
    }

    g_object_set(sendRtp, "emit-signals", true, "async", false, "drop", true, "wait-on-eos", false, nullptr);
    g_object_set(sendRtcp, "emit-signals", true, "async", false, "drop", true, "wait-on-eos", false, nullptr);
    g_signal_connect_swapped(sendRtp, "new-sample",
                             G_CALLBACK(+[](QXmppCallStreamPrivate *p, GstElement *appsink) -> GstFlowReturn {
                                 return p->sendDatagram(appsink, RTP_COMPONENT);
                             }),
                             this);
    g_signal_connect_swapped(sendRtcp, "new-sample",
                             G_CALLBACK(+[](QXmppCallStreamPrivate *p, GstElement *appsink) -> GstFlowReturn {
                                 return p->sendDatagram(appsink, RTCP_COMPONENT);
                             }),
                             this);

    receiveRtp = gst_element_factory_make("appsrc", nullptr);
    receiveRtcp = gst_element_factory_make("appsrc", nullptr);
    if (!receiveRtp || !receiveRtcp) {
        qFatal("Failed to create appsrcs");
    }

    g_object_set(receiveRtp, "is-live", true, nullptr);
    g_object_set(receiveRtcp, "is-live", true, nullptr);
    setupReceiving(RTP_COMPONENT, receiveRtp);
    setupReceiving(RTCP_COMPONENT, receiveRtcp);

    if (!gst_bin_add(GST_BIN(iceReceiveBin), receiveRtp) ||
        !gst_bin_add(GST_BIN(iceReceiveBin), receiveRtcp) ||
        !gst_bin_add(GST_BIN(iceSendBin), sendRtp) ||
        !gst_bin_add(GST_BIN(iceSendBin), sendRtcp)) {
        qFatal("Failed to add appsrc / appsink elements to respective bins");
    }

    /* Trigger creation of necessary pads */
    GstPadPtr dummyPad = gst_element_request_pad_simple(rtpBin, u"send_rtp_sink_%1"_s.arg(id).toLatin1().data());
    dummyPad.reset();

    /* Link pads - receiving side */
    GstPadPtr rtpRecvPad = gst_element_get_static_pad(receiveRtp, "src");
    GstPadPtr rtcpRecvPad = gst_element_get_static_pad(receiveRtcp, "src");

    if (useDtls) {
        GstPadPtr dtlsRtpSinkPad = gst_element_get_static_pad(dtlsSrtpDecoder, "sink");
        GstPadPtr dtlsRtcpSinkPad = gst_element_get_static_pad(dtlsSrtcpDecoder, "sink");
        linkPads(rtpRecvPad, dtlsRtpSinkPad);
        linkPads(rtcpRecvPad, dtlsRtcpSinkPad);
        rtpRecvPad = gst_element_get_static_pad(dtlsSrtpDecoder, "rtp_src");
        rtcpRecvPad = gst_element_get_static_pad(dtlsSrtcpDecoder, "rtcp_src");
    }

    GstPadPtr rtpSinkPad = gst_element_request_pad_simple(rtpBin, u"recv_rtp_sink_%1"_s.arg(id).toLatin1().data());
    GstPadPtr rtcpSinkPad = gst_element_request_pad_simple(rtpBin, u"recv_rtcp_sink_%1"_s.arg(id).toLatin1().data());
    linkPads(internalRtpRecvPad, rtpSinkPad);
    linkPads(internalRtcpRecvPad, rtcpSinkPad);

    if (!gst_ghost_pad_set_target(GST_GHOST_PAD(internalRtpRecvPad), rtpRecvPad) ||
        !gst_ghost_pad_set_target(GST_GHOST_PAD(internalRtcpRecvPad), rtcpRecvPad)) {
        qFatal("Failed to link rtp recv pads to internal ghost pads");
    }

    /* Link pads - sending side */
    GstPadPtr rtpSendPad = gst_element_get_static_pad(sendRtp, "sink");
    GstPadPtr rtcpSendPad = gst_element_get_static_pad(sendRtcp, "sink");

    if (useDtls) {
        GstPadPtr dtlsRtpSrcPad = gst_element_get_static_pad(dtlsSrtpEncoder, "src");
        GstPadPtr dtlsRtcpSrcPad = gst_element_get_static_pad(dtlsSrtcpEncoder, "src");
        linkPads(dtlsRtpSrcPad, rtpSendPad);
        linkPads(dtlsRtcpSrcPad, rtcpSendPad);
        rtpSendPad = gst_element_request_pad_simple(dtlsSrtpEncoder, u"rtp_sink_%1"_s.arg(id).toLatin1().data());
        rtcpSendPad = gst_element_request_pad_simple(dtlsSrtcpEncoder, u"rtcp_sink_%1"_s.arg(id).toLatin1().data());
    }

    if (!gst_ghost_pad_set_target(GST_GHOST_PAD(internalRtpPad), rtpSendPad) ||
        !gst_ghost_pad_set_target(GST_GHOST_PAD(internalRtcpPad), rtcpSendPad)) {
        qFatal("Failed to link rtp send pads to internal ghost pads");
    }

    // We need frequent RTCP reports for the bandwidth controller
    GstElement *rtpSession;
    g_signal_emit_by_name(rtpBin, "get-session", static_cast<uint>(id), &rtpSession);
    g_object_set(rtpSession, "rtcp-min-interval", 100'000'000, nullptr);

    gst_element_sync_state_with_parent(iceReceiveBin);
    gst_element_sync_state_with_parent(iceSendBin);

    GstPadPtr rtpbinRtpSendPad = gst_element_get_static_pad(rtpBin, u"send_rtp_src_%1"_s.arg(id).toLatin1().data());
    GstPadPtr rtpbinRtcpSendPad = gst_element_request_pad_simple(rtpBin, u"send_rtcp_src_%1"_s.arg(id).toLatin1().data());
    linkPads(rtpbinRtpSendPad, internalRtpPad);
    linkPads(rtpbinRtcpSendPad, internalRtcpPad);
}

QXmppCallStreamPrivate::~QXmppCallStreamPrivate()
{
    // gst_bin_remove() doesn't stop the elements
    for (auto *bin : { encoderBin, decoderBin, iceSendBin, iceReceiveBin }) {
        if (bin) {
            gst_element_set_locked_state(bin, true);
            gst_element_set_state(bin, GST_STATE_NULL);
        }
    }
    connection->close();

    // Remove elements from pipeline
    if ((encoderBin && !gst_bin_remove(GST_BIN(pipeline), encoderBin)) ||
        (decoderBin && !gst_bin_remove(GST_BIN(pipeline), decoderBin)) ||
        !gst_bin_remove(GST_BIN(pipeline), iceSendBin) ||
        !gst_bin_remove(GST_BIN(pipeline), iceReceiveBin)) {
        qFatal("Failed to remove bins from pipeline");
    }
}

GstFlowReturn QXmppCallStreamPrivate::sendDatagram(GstElement *appsink, int component)
{
    GstSamplePtr sample;
    g_signal_emit_by_name(appsink, "pull-sample", sample.reassignRef());
    if (!sample) {
        qFatal("Could not get sample");
        return GST_FLOW_ERROR;
    }

    GstMapInfo mapInfo;
    GstBuffer *buffer = gst_sample_get_buffer(sample);
    if (!buffer) {
        qFatal("Could not get buffer");
        return GST_FLOW_ERROR;
    }
    if (!gst_buffer_map(buffer, &mapInfo, GST_MAP_READ)) {
        qFatal("Could not map buffer");
        return GST_FLOW_ERROR;
    }
    QByteArray datagram;
    datagram.resize(mapInfo.size);
    std::memcpy(datagram.data(), mapInfo.data, mapInfo.size);
    gst_buffer_unmap(buffer, &mapInfo);

    if (connection->component(component)->isConnected() &&
        connection->component(component)->sendDatagram(datagram) != datagram.size()) {
        return GST_FLOW_ERROR;
    }
    return GST_FLOW_OK;
}

// RFC 7983, section 7
static bool isDtlsPacket(const QByteArray &datagram)
{
    return !datagram.isEmpty() && uchar(datagram[0]) >= 20 && uchar(datagram[0]) <= 63;
}

void QXmppCallStreamPrivate::setupReceiving(int component, GstElement *appsrc)
{
    auto *iceComponent = connection->component(component);

    if (!useDtls) {
        connect(iceComponent, &QXmppIceComponent::datagramReceived, this, [this, appsrc](const QByteArray &datagram) {
            datagramReceived(datagram, appsrc);
        });
        return;
    }

    // The peer may be connected before us: keep its DTLS packets until we can respond.
    constexpr qsizetype MAX_PENDING_DATAGRAMS = 16;
    auto pending = std::make_shared<QList<QByteArray>>();

    connect(iceComponent, &QXmppIceComponent::datagramReceived, this, [this, iceComponent, appsrc, pending](const QByteArray &datagram) {
        if (iceComponent->isConnected()) {
            datagramReceived(datagram, appsrc);
        } else if (isDtlsPacket(datagram)) {
            if (pending->size() >= MAX_PENDING_DATAGRAMS) {
                pending->removeFirst();
            }
            pending->append(datagram);
        }
    });
    connect(iceComponent, &QXmppIceComponent::connected, this, [this, appsrc, pending] {
        const auto datagrams = std::exchange(*pending, {});
        for (const auto &datagram : datagrams) {
            datagramReceived(datagram, appsrc);
        }
    });
}

void QXmppCallStreamPrivate::datagramReceived(const QByteArray &datagram, GstElement *appsrc)
{
    GstBufferPtr buffer = gst_buffer_new_and_alloc(datagram.size());
    GstMapInfo mapInfo;
    if (!gst_buffer_map(buffer, &mapInfo, GST_MAP_WRITE)) {
        qFatal("Could not map buffer");
        return;
    }
    std::memcpy(mapInfo.data, datagram.data(), mapInfo.size);
    gst_buffer_unmap(buffer, &mapInfo);
    GstFlowReturn ret;
    g_signal_emit_by_name(appsrc, "push-buffer", buffer.get(), &ret);
}

void QXmppCallStreamPrivate::addEncoder(QXmppCallPrivate::GstCodec &codec)
{
    q->debug(u"Adding encoder for %1 (channels=%2, clockrate=%3)"_s
                 .arg(codec.name, QString::number(codec.channels), QString::number(codec.clockrate)));

    // Remove old encoder and payloader if they exist
    if (encoderBin) {
        if (!gst_bin_remove(GST_BIN(pipeline), encoderBin)) {
            qFatal("Failed to remove existing encoder bin");
        }
    }
    encoderBin = gst_bin_new(u"encoder_%1"_s.arg(id).toLatin1().data());
    if (!gst_bin_add(GST_BIN(pipeline), encoderBin)) {
        qFatal("Failed to add encoder bin to wrapper");
        return;
    }

    sendPad = gst_ghost_pad_new_no_target(nullptr, GST_PAD_SINK);
    gst_element_add_pad(encoderBin, sendPad);

    // Create new elements
    GstElement *queue = gst_element_factory_make("queue", nullptr);
    if (!queue) {
        qFatal("Failed to create queue");
        return;
    }

    GstElement *pay = createElement(codec.gstPay);
    if (!pay) {
        qFatal("Failed to create payloader");
        return;
    }
    g_object_set(pay, "pt", codec.pt, "ssrc", localSsrc, nullptr);

    auto encoderDescription = codec.encoder();
    q->debug(u"Using encoder %1"_s.arg(encoderDescription));
    if (media == VIDEO_MEDIA) {
        // Hardware decoders only support 4:2:0, but x264enc would also encode the 4:2:2 of cameras.
        encoderDescription.prepend(u"videoconvert ! capsfilter caps=video/x-raw,format=(string){I420,NV12} ! "_s);
    }
    GstElement *encoder = createBin(encoderDescription);
    if (!encoder) {
        qFatal("Failed to create encoder");
        return;
    }

    gst_bin_add_many(GST_BIN(encoderBin), queue, encoder, pay, nullptr);

    if (!gst_element_link_pads(pay, "src", rtpBin, u"send_rtp_sink_%1"_s.arg(id).toLatin1().data()) ||
        !gst_element_link_many(queue, encoder, pay, nullptr)) {
        qFatal("Could not link all encoder pads");
        return;
    }

    GstPadPtr queueSinkPad = gst_element_get_static_pad(queue, "sink");
    if (!gst_ghost_pad_set_target(GST_GHOST_PAD(sendPad), queueSinkPad)) {
        qFatal("Failed to set send pad");
        return;
    }

    if (sendPadCbReady()) {
        sendPadCB(sendPad);
    }

    gst_element_sync_state_with_parent(encoderBin);
}

void QXmppCallStreamPrivate::addDecoder(GstPad *pad, QXmppCallPrivate::GstCodec &codec)
{
    // Remove old decoder and depayloader if they exist
    if (decoderBin) {
        if (!gst_bin_remove(GST_BIN(pipeline), decoderBin)) {
            qFatal("Failed to remove existing decoder bin");
        }
    }
    decoderBin = gst_bin_new(u"decoder_%1"_s.arg(id).toLatin1().data());
    if (!gst_bin_add(GST_BIN(pipeline), decoderBin)) {
        qFatal("Failed to add decoder bin to wrapper");
        return;
    }

    receivePad = gst_ghost_pad_new_no_target(nullptr, GST_PAD_SRC);
    GstPad *internalReceivePad = gst_ghost_pad_new_no_target(nullptr, GST_PAD_SINK);
    gst_element_add_pad(decoderBin, receivePad);
    gst_element_add_pad(decoderBin, internalReceivePad);

    // Create new elements
    GstElement *depay = createBin(codec.depayloader());
    if (!depay) {
        qFatal("Failed to create depayloader");
        return;
    }

    GstElement *queue = gst_element_factory_make("queue", nullptr);
    if (!queue) {
        qFatal("Failed to create queue");
        return;
    }

    gst_bin_add_many(GST_BIN(decoderBin), depay, queue, nullptr);

    GstPadPtr depaySinkPad = gst_element_get_static_pad(depay, "sink");
    if (!gst_ghost_pad_set_target(GST_GHOST_PAD(internalReceivePad), depaySinkPad)) {
        qFatal("Failed to set receive pad");
    }

    GstPadPtr queueSrcPad = gst_element_get_static_pad(queue, "src");
    if (!gst_ghost_pad_set_target(GST_GHOST_PAD(receivePad), queueSrcPad)) {
        qFatal("Failed to set receive pad");
    }

    linkPads(pad, internalReceivePad);

    // Which hardware decoders can be used depends on the profile and resolution of the stream.
    GstPadPtr depaySrcPad = gst_element_get_static_pad(depay, "src");
    onFirstCaps(depaySrcPad, [bin = decoderBin, depay, queue, codec](GstCaps *caps) {
        const auto description = codec.decoder(caps);
        GstElement *decoder = createBin(description);
        if (!decoder || !gst_bin_add(GST_BIN(bin), decoder) || !gst_element_link_many(depay, decoder, queue, nullptr)) {
            qWarning() << "QXmppCall: Could not add decoder" << description << "for" << GCharPtr(gst_caps_to_string(caps)).get();
            return;
        }
        gst_element_sync_state_with_parent(decoder);
        qDebug() << "QXmppCall: Using decoder" << description;
    });

    gst_element_sync_state_with_parent(decoderBin);

    if (receivePadCbReady()) {
        receivePadCB(receivePad);
    }
}

bool QXmppCallStreamPrivate::isDtlsClient() const
{
    return dtlsPeerSetup && (dtlsPeerSetup == Actpass || dtlsPeerSetup == Passive);
}

void QXmppCallStreamPrivate::enableDtlsClientMode()
{
    if (dtlsClientModeEnabled) {
        return;
    }
    dtlsClientModeEnabled = true;

    // The handshake starts immediately in client mode, but packets are dropped until ICE is connected.
    const auto startOnceConnected = [this](int component, GstElement *encoder) {
        const auto start = [encoder]() {
            gst_element_set_state(encoder, GST_STATE_READY);
            g_object_set(encoder, "is-client", true, nullptr);
            gst_element_set_state(encoder, GST_STATE_PLAYING);
        };

        auto *iceComponent = connection->component(component);
        if (iceComponent->isConnected()) {
            start();
        } else {
            connect(iceComponent, &QXmppIceComponent::connected, this, start, Qt::SingleShotConnection);
        }
    };
    startOnceConnected(RTP_COMPONENT, dtlsSrtpEncoder);
    startOnceConnected(RTCP_COMPONENT, dtlsSrtcpEncoder);
}

void QXmppCallStreamPrivate::onDtlsConnectionStateChanged(GstDtlsConnectionState state)
{
    if (state == GstDtlsConnectionState::Connected && !dtlsHandshakeComplete) {
        q->info(u"DTLS-SRTP handshake completed (%1)."_s.arg(media));

        dtlsHandshakeComplete = true;
        if (sendPadCbReady()) {
            sendPadCB(sendPad);
        }
        if (receivePadCbReady()) {
            receivePadCB(receivePad);
        }
    }
}

void QXmppCallStreamPrivate::onPeerCertificateReceived(const QByteArray &digest)
{
    // ignore subsequent calls with the same certificate (happens) or after a mismatch
    if (peerCertificateDigest == digest || peerCertificateMismatch) {
        return;
    }
    peerCertificateDigest = digest;

    q->debug(u"DTLS-SRTP remote peer fingerprint received: %1"_s.arg(QString::fromUtf8(peerCertificateDigest.toHex())));
    peerCertificateMismatch = expectedPeerCertificateDigest != peerCertificateDigest;
    Q_EMIT peerCertificateReceived(!peerCertificateMismatch);
}

/*!
    \class QXmppCallStream
    \inmodule QXmpp
    \inheaderfile QXmppCallStream.h

    The QXmppCallStream class represents an RTP stream in a VoIP call.

    \note THIS API IS NOT FINALIZED YET

    \since QXmpp 1.3
*/

QXmppCallStream::QXmppCallStream(GstElement *pipeline, GstElement *rtpbin, QString media, QString creator, QString name, int id, bool useDtls, QObject *parent)
    : QXmppLoggable(parent),
      d(new QXmppCallStreamPrivate(this, pipeline, rtpbin, std::move(media), std::move(creator), std::move(name), id, useDtls))
{
}

/*! Returns the JID of the creator of the call stream. */
QString QXmppCallStream::creator() const
{
    return d->creator;
}

/*! Returns the media type of the stream, "audio" or "video". */
QString QXmppCallStream::media() const
{
    return d->media;
}

/*!
    Returns the name of the stream (e.g. "webcam" or "voice").

    There is no defined format and there are no predefined values for this.
*/
QString QXmppCallStream::name() const
{
    return d->name;
}

/*! Returns the local ID of the stream. */
int QXmppCallStream::id() const
{
    return d->id;
}

/*!
    Sets a gstreamer receive pad callback.

    Can be used to process or display the received data.

    \a cb.
*/
void QXmppCallStream::setReceivePadCallback(std::function<void(GstPad *)> cb)
{
    d->receivePadCB = std::move(cb);
    if (d->receivePadCbReady()) {
        d->receivePadCB(d->receivePad);
    }
}

/*!
    Sets a gstreamer send pad callback.

    Can be used to send the stream input.

    \a cb.
*/
void QXmppCallStream::setSendPadCallback(std::function<void(GstPad *)> cb)
{
    d->sendPadCB = std::move(cb);
    if (d->sendPadCbReady()) {
        d->sendPadCB(d->sendPad);
    }
}

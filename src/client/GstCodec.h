// SPDX-FileCopyrightText: 2019 Niels Ole Salscheider <ole@salscheider.org>
// SPDX-FileCopyrightText: 2025 Linus Jahn <lnj@kaidan.im>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#ifndef GSTCODEC_H
#define GSTCODEC_H

#include "GstWrapper.h"

#include <QList>
#include <QString>

namespace QXmpp::Private {

// The elements are described like in gst-launch-1.0, see createBin().
struct GstCodec {
    int pt;
    QString name;
    int channels;
    uint clockrate;
    QLatin1String gstPay;
    QLatin1String gstDepay;
    QLatin1String gstEnc;
    QLatin1String gstDec;
    // Hardware elements in the order of preference, gstEnc and gstDec are used if none of them works.
    QList<QLatin1String> hardwareEncoders = {};
    QList<QLatin1String> hardwareDecoders = {};
    // Determines the profile, resolution etc. and converts to the stream format of the decoder
    QLatin1String gstParse = {};

    bool isSupported() const;
    // Description of the best working encoder, empty if there is none
    QString encoder() const;
    // Description of the best working decoder for the caps, empty if there is none
    QString decoder(GstCaps *caps = nullptr) const;
    // Description of the depayloader and the parser
    QString depayloader() const;

private:
    QString parser() const;
};

QList<GstCodec> supportedVideoCodecs();
QList<GstCodec> supportedAudioCodecs();

}  // namespace QXmpp::Private

#endif

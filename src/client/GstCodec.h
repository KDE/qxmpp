// SPDX-FileCopyrightText: 2019 Niels Ole Salscheider <ole@salscheider.org>
// SPDX-FileCopyrightText: 2025 Linus Jahn <lnj@kaidan.im>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#ifndef GSTCODEC_H
#define GSTCODEC_H

#include <QList>
#include <QString>

namespace QXmpp::Private {

// The elements are described like in gst-launch-1.0, see createElement().
struct GstCodec {
    int pt;
    QString name;
    int channels;
    uint clockrate;
    QLatin1String gstPay;
    QLatin1String gstDepay;
    QLatin1String gstEnc;
    QLatin1String gstDec;

    bool isSupported() const;
};

QList<GstCodec> supportedVideoCodecs();
QList<GstCodec> supportedAudioCodecs();

}  // namespace QXmpp::Private

#endif

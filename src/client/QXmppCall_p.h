// SPDX-FileCopyrightText: 2019 Jeremy Lainé <jeremy.laine@m4x.org>
// SPDX-FileCopyrightText: 2019 Niels Ole Salscheider <ole@salscheider.org>
// SPDX-FileCopyrightText: 2025 Linus Jahn <lnj@kaidan.im>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#ifndef QXMPPCALL_P_H
#define QXMPPCALL_P_H

#include "QXmppCall.h"
#include "QXmppError.h"
#include "QXmppJingleIq.h"

#include "GstCodec.h"
#include "GstWrapper.h"
#include "StringLiterals.h"

#include <gst/gst.h>

#include <QList>
#include <QPointer>

//
//  W A R N I N G
//  -------------
//
// This file is not part of the QXmpp API.
// This header file may change from version to version without notice,
// or even be removed.
//
// We mean it.
//

class QXmppCallStream;

class QXmppCallPrivate : public QObject
{
    Q_OBJECT
public:
    using GstElementPtr = QXmpp::Private::GstElementPtr;
    using GstCodec = QXmpp::Private::GstCodec;

    explicit QXmppCallPrivate(const QString &jid, const QString &sid, QXmppCall::Direction direction, QPointer<QXmppCallManager> manager, QXmppCall::State state, QXmppError &&error, QXmppCall *qq);
    ~QXmppCallPrivate();

    void ssrcActive(uint sessionId, uint ssrc);
    void padAdded(GstPad *pad);
    GstCaps *ptMap(uint sessionId, uint pt);

    QXmppCallStream *createStream(const QString &media, const QString &creator, const QString &name);
    QXmppJingleIq::Content localContent(QXmppCallStream *stream) const;
    QXmppJingleIq createIq(QXmppJingleIq::Action action) const;

    bool handleDescription(QXmppCallStream *stream, const QXmppJingleIq::Content &content);
    std::variant<QXmppIq, QXmppStanza::Error> handleRequest(QXmppJingleIq &&iq);
    bool handleTransport(QXmppCallStream *stream, const QXmppJingleIq::Content &content);
    void setState(QXmppCall::State state);
    void sendInvite();
    void terminate(QXmppJingleReason reason, bool delay = false);

    bool isOwn(QXmppCallStream *stream) const;

    QXmppCall::Direction direction;
    QString jid;
    bool useDtls = false;
    bool videoSupported = false;
    QPointer<QXmppCallManager> manager;
    QString sid;
    QXmppCall::State state = QXmppCall::ConnectingState;
    QXmppError error;

    GstElementPtr pipeline;
    GstElement *rtpBin;

    // Media streams
    QList<QXmppCallStream *> streams;
    int nextId = 0;

    // Supported codecs
    QList<GstCodec> videoCodecs;
    QList<GstCodec> audioCodecs;

private:
    QXmppCall *q;
};

#endif

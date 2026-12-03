// SPDX-FileCopyrightText: 2011 Jeremy Lainé <jeremy.laine@m4x.org>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#ifndef QXMPPPASSWORDCHECKER_H
#define QXMPPPASSWORDCHECKER_H

#include "QXmppGlobal.h"

#include <QObject>

/*!
    \inmodule QXmpp
    \inheaderfile QXmppPasswordChecker.h

    \brief The QXmppPasswordRequest class represents a password request.
*/
class QXMPP_EXPORT QXmppPasswordRequest
{
public:
    /*!
        This enum is used to describe request types.

        \value CheckPassword
    */
    enum Type {
        CheckPassword = 0
    };

    QString domain() const;
    void setDomain(const QString &domain);

    QString password() const;
    void setPassword(const QString &password);

    QString username() const;
    void setUsername(const QString &username);

private:
    QString m_domain;
    QString m_password;
    QString m_username;
};

/*!
    \inmodule QXmpp
    \inheaderfile QXmppPasswordChecker.h

    \brief The QXmppPasswordReply class represents a password reply.
*/
class QXMPP_EXPORT QXmppPasswordReply : public QObject
{
    Q_OBJECT

public:
    /*!
        This enum is used to describe authentication errors.

        \value NoError
        \value AuthorizationError
        \value TemporaryError
    */
    enum Error {
        NoError = 0,
        AuthorizationError,
        TemporaryError
    };

    QXmppPasswordReply(QObject *parent = nullptr);

    QByteArray digest() const;
    void setDigest(const QByteArray &digest);

    QString password() const;
    void setPassword(const QString &password);

    QXmppPasswordReply::Error error() const;
    void setError(QXmppPasswordReply::Error error);

    bool isFinished() const;

    Q_SLOT void finish();
    Q_SLOT void finishLater();

    /*! This signal is emitted when the reply has finished. */
    Q_SIGNAL void finished();

private:
    QByteArray m_digest;
    QString m_password;
    QXmppPasswordReply::Error m_error;
    bool m_isFinished;
};

/*!
    \inmodule QXmpp
    \inheaderfile QXmppPasswordChecker.h

    \brief The QXmppPasswordChecker class represents an abstract password checker.
*/

class QXMPP_EXPORT QXmppPasswordChecker
{
public:
    virtual QXmppPasswordReply *checkPassword(const QXmppPasswordRequest &request);
    virtual QXmppPasswordReply *getDigest(const QXmppPasswordRequest &request);
    virtual bool hasGetPassword() const;

protected:
    virtual QXmppPasswordReply::Error getPassword(const QXmppPasswordRequest &request, QString &password);
};

#endif

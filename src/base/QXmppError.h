// SPDX-FileCopyrightText: 2022 Linus Jahn <lnj@kaidan.im>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#ifndef QXMPPERROR_H
#define QXMPPERROR_H

#include "QXmppGlobal.h"

#include <any>
#include <optional>

class QFileDevice;
class QIODevice;
class QNetworkReply;

/*!
    \inmodule QXmpp
    \inheaderfile QXmppError.h

    \brief The QXmppError struct describes an error with a human-readable description and an
    optional typed error value.

    Generic error class holding a description and a more specific error object. The specific error
    usually is something like a QXmppStanza::Error or an enum.

    \since QXmpp 1.5
*/
struct QXMPP_EXPORT QXmppError {
    QString description;
    std::any error;

    static QXmppError fromIoDevice(const QIODevice &device);
    static QXmppError fromNetworkReply(const QNetworkReply &reply);
    static QXmppError fromFileDevice(const QFileDevice &file);

    bool isFileError() const;
    bool isNetworkError() const;
    bool isStanzaError() const;

    template<typename T>
    bool holdsType() const
    {
        return error.type().hash_code() == typeid(T).hash_code();
    }
    template<typename T>
    std::optional<T> value() const
    {
        // any_cast always checks this, to avoid an additional check we use exceptions
        try {
            return std::any_cast<T>(error);
        } catch (const std::bad_any_cast &) {
            return {};
        }
    }
    template<typename T>
    std::optional<T> takeValue()
    {
        // we can't use unchecked any_cast with moving because we can't access the error after a
        // failed any_cast
        if (error.type().hash_code() == typeid(T).hash_code()) {
            auto value = std::any_cast<T>(std::move(error));
            error = std::any();
            return value;
        }
        return {};
    }
};

namespace QXmpp {

// defined here so that QXmppError is available

/*!
    \fn template<typename T> const QXmppError &QXmpp::getError(const QXmpp::Result<T> &r)

    Returns the error of a result \a r or throws.

    \since QXmpp 1.13
*/
template<typename T>
const QXmppError &getError(const Result<T> &r) { return std::get<QXmppError>(r); }

/*!
    \fn template<typename T> QXmppError &QXmpp::getError(QXmpp::Result<T> &r)
    \overload

    Returns the error of a result \a r or throws.

    \since QXmpp 1.13
*/
template<typename T>
QXmppError &getError(Result<T> &r) { return std::get<QXmppError>(r); }

/*!
    \fn template<typename T> QXmppError QXmpp::getError(QXmpp::Result<T> &&r)
    \overload

    Returns the error of a result \a r or throws.

    \since QXmpp 1.13
*/
template<typename T>
QXmppError getError(Result<T> &&r) { return std::get<QXmppError>(std::move(r)); }

}  // namespace QXmpp

#endif  // QXMPPERROR_H

// SPDX-FileCopyrightText: 2024 Linus Jahn <lnj@kaidan.im>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#ifndef QXMPPFALLBACK_H
#define QXMPPFALLBACK_H

#include "QXmppGlobal.h"

#include <optional>

#include <QSharedDataPointer>
#include <QStringView>

class QDomElement;
class QXmlStreamWriter;

struct QXmppFallbackPrivate;

class QXMPP_EXPORT QXmppFallback
{
public:
    enum Element {
        Body,
        Subject,
    };

    struct Range {
        /*! Start index of the range, in characters (Unicode code points) */
        uint32_t start;
        /*! End index of the range (exclusive), in characters (Unicode code points) */
        uint32_t end;
    };

    struct Reference {
        /*! Element of the message stanza this refers to */
        Element element;
        /*! Optional character range in the text */
        std::optional<Range> range;
    };

    QXmppFallback(const QString &forNamespace, const QList<Reference> &references);
    QXMPP_PRIVATE_DECLARE_RULE_OF_SIX(QXmppFallback)

    const QString &forNamespace() const;
    void setForNamespace(const QString &);

    const QList<Reference> &references() const;
    void setReferences(const QList<Reference> &);

    static uint32_t characterCount(QStringView text);

    static std::optional<QXmppFallback> fromDom(const QDomElement &);
    void toXml(QXmlStreamWriter *) const;

private:
    QSharedDataPointer<QXmppFallbackPrivate> d;
};

#endif  // QXMPPFALLBACK_H

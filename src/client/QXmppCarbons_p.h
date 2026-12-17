// SPDX-FileCopyrightText: 2026 Linus Jahn <lnj@kaidan.im>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#ifndef QXMPPCARBONS_P_H
#define QXMPPCARBONS_P_H

#include "QXmppConstants_p.h"

#include "XmlWriter.h"

namespace QXmpp::Private {

// XEP-0280: Message Carbons, IQ payloads for enabling and disabling carbons.
// Only ever sent, never received.
struct CarbonsEnable {
    static constexpr std::tuple XmlTag = { u"enable", ns_carbons };

    void toXml(XmlWriter &w) const { w.write(Element { XmlTag }); }
};

struct CarbonsDisable {
    static constexpr std::tuple XmlTag = { u"disable", ns_carbons };

    void toXml(XmlWriter &w) const { w.write(Element { XmlTag }); }
};

}  // namespace QXmpp::Private

#endif  // QXMPPCARBONS_P_H

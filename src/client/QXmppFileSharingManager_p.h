// SPDX-FileCopyrightText: 2026 Linus Jahn <lnj@kaidan.im>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#ifndef QXMPPFILESHARINGMANAGER_P_H
#define QXMPPFILESHARINGMANAGER_P_H

#include "QXmppGlobal.h"

#include <any>
#include <chrono>

//
//  W A R N I N G
//  -------------
//
// This file is not part of the QXmpp API.
//
// This header file may change from version to version without notice,
// or even be removed.
//
// We mean it.
//

class QXmppFileShare;
class QXmppFileSharingManager;

namespace QXmpp::Private {

// Sets how long the generated metadata of a file is waited for after uploading and hashing it.
QXMPP_PRIVATE_EXPORT void setMetadataTimeout(QXmppFileSharingManager &manager, std::chrono::milliseconds timeout);
// Adds a source of any type, e.g. of a provider in tests.
QXMPP_PRIVATE_EXPORT void addFileSource(QXmppFileShare &fileShare, const std::any &source);

}  // namespace QXmpp::Private

#endif  // QXMPPFILESHARINGMANAGER_P_H

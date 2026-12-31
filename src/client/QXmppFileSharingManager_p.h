// SPDX-FileCopyrightText: 2026 Linus Jahn <lnj@kaidan.im>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#ifndef QXMPPFILESHARINGMANAGER_P_H
#define QXMPPFILESHARINGMANAGER_P_H

#include "QXmppGlobal.h"

#include <any>
#include <chrono>
#include <optional>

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

class QXmppBitsOfBinaryDataList;
class QXmppFileMetadata;
class QXmppFileShare;
class QXmppFileSharingManager;
class QByteArray;
class QMimeType;
class QSize;
class QUrl;

namespace QXmpp::Private {

// Sets how long the generated metadata of a file is waited for after uploading and hashing it.
QXMPP_PRIVATE_EXPORT void setMetadataTimeout(QXmppFileSharingManager &manager, std::chrono::milliseconds timeout);
// Adds a source of any type, e.g. of a provider in tests.
QXMPP_PRIVATE_EXPORT void addFileSource(QXmppFileShare &fileShare, const std::any &source);

// The source, or one without its URLs that do not use TLS. Empty if no URL is left, unless
// allowInsecure is set.
std::optional<std::any> secureSource(const std::any &source, bool allowInsecure);
// The first URL of a source, empty if it has none.
QUrl firstSourceUrl(const std::any &source);
// Adds a thumbnail to the metadata of a file, its data is sent as data blob (XEP-0231).
void appendThumbnail(QXmppFileMetadata &metadata, QXmppBitsOfBinaryDataList &dataBlobs, const QByteArray &data, const QMimeType &mediaType, QSize dimensions);

}  // namespace QXmpp::Private

#endif  // QXMPPFILESHARINGMANAGER_P_H

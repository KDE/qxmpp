// SPDX-FileCopyrightText: 2026 Linus Jahn <lnj@kaidan.im>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#ifndef QXMPPFILEDOWNLOADNAMES_P_H
#define QXMPPFILEDOWNLOADNAMES_P_H

#include <optional>

#include <QString>

class QDir;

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

namespace QXmpp::Private {

// Marks a downloaded file as coming from the internet, so the system warns before opening it, e.g.
// if it is an executable: Mark of the Web on Windows, quarantine on macOS. Fails silently, e.g. on
// file systems without alternate data streams or extended attributes.
void markAsDownloaded(const QString &filePath);

// The hidden name of a file being downloaded.
QString createPartialFileName();
// Removes incomplete downloads in directory, e.g. left after a crash, that have not been changed
// for some time.
void removeStalePartialFiles(const QDir &directory);

// Moves a file to a name not used yet in the directory. Returns the path.
std::optional<QString> moveToUniqueName(const QString &filePath, const QDir &directory, const QString &filename);

}  // namespace QXmpp::Private

#endif  // QXMPPFILEDOWNLOADNAMES_P_H

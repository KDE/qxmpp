// SPDX-FileCopyrightText: 2026 Linus Jahn <lnj@kaidan.im>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#include "QXmppFileDownloadNames_p.h"
#include "QXmppFileMetadata.h"
#include "QXmppFileSharingManager.h"
#include "QXmppUtils_p.h"

#include "StringLiterals.h"

#include <algorithm>
#include <array>
#include <chrono>

#include <QCoreApplication>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QMimeType>
#include <QRegularExpression>

#ifdef Q_OS_MACOS
#include <sys/xattr.h>
#endif

using namespace QXmpp;
using namespace QXmpp::Private;

// Whether the system handles files with the extension itself when they are opened, e.g. by following
// a link or running commands, like the extensions browsers rename downloads with (e.g. Chromium).
static bool isShellIntegrated(const QString &filename)
{
    static constexpr std::array extensions = {
        // Windows
        u"lnk", u"local", u"url", u"scf", u"library-ms", u"search-ms", u"searchconnector-ms",
        u"settingcontent-ms", u"appref-ms", u"application", u"website", u"theme", u"themepack",
        u"deskthemepack",
        // Linux, kdelnk is the old name of desktop entries still read by KDE
        u"desktop", u"kdelnk",
        // macOS
        u"fileloc", u"webloc", u"inetloc", u"terminal", u"command", u"tool"
    };
    // configure the directory on Windows
    static constexpr std::array names = { u"desktop.ini", u"autorun.inf" };

    const auto extension = QFileInfo(filename).suffix();
    // a CLSID makes the Windows Explorer handle the file as that object
    if (extension.startsWith(u'{') && extension.endsWith(u'}')) {
        return true;
    }
    auto equals = [](const QString &string) {
        return [&](QStringView value) { return string.compare(value, Qt::CaseInsensitive) == 0; };
    };
    return std::ranges::any_of(extensions, equals(extension)) || std::ranges::any_of(names, equals(filename));
}

// Characters not allowed in file names on Windows, macOS or Android (FAT, exFAT), or confusing
// (e.g. direction overrides and line breaks).
static bool isAllowedInFileName(char32_t c)
{
    switch (QChar::category(c)) {
    case QChar::Other_Control:
    case QChar::Other_Format:
    case QChar::Other_Surrogate:
    case QChar::Separator_Line:
    case QChar::Separator_Paragraph:
        return false;
    default:
        return c >= 0x80 || !QStringView(u"<>:\"/\\|?*").contains(QChar(c));
    }
}

// Windows ignores dots and spaces at the end of names.
static void chopDotsAndSpaces(QString &name)
{
    while (name.endsWith(u'.') || name.endsWith(u' ')) {
        name.chop(1);
    }
}

/*!
    Returns the name that a received file with \a metadata is stored with by
    QXmppFileSharingManager::downloadFile(), except for a number added if the name is already used.

    The name in the metadata is chosen by the sender. The returned one contains no path, does not
    hide the file, has an extension matching the media type and is not handled by the system
    specially, on any platform. Invisible characters are removed, e.g. those changing the text
    direction, which can make \c exe look like the beginning of the name instead of its extension.

    Applications should show this name before a file is downloaded instead of
    QXmppFileMetadata::filename(), and the name of the stored file afterwards. Otherwise, users may
    open a file of another type than the shown one.

    \since QXmpp 1.18
*/
QString FileSharing::safeFilename(const QXmppFileMetadata &metadata)
{
    // Most file systems allow 255 bytes, a number and ".download" may be added.
    constexpr qsizetype MaxFileNameSize = 200;

    QString name;
    const auto originalName = metadata.filename().value_or(QString());
    for (qsizetype i = 0; i < originalName.size(); i++) {
        char32_t c = originalName.at(i).unicode();
        if (QChar::isHighSurrogate(c) && i + 1 < originalName.size() && originalName.at(i + 1).isLowSurrogate()) {
            c = QChar::surrogateToUcs4(originalName.at(i), originalName.at(i + 1));
            i++;
        }
        if (c == u'/' || c == u'\\') {
            name.clear();
        } else if (isAllowedInFileName(c)) {
            name.append(QString::fromUcs4(&c, 1));
        }
    }
    while (name.startsWith(u'.') || name.startsWith(u' ')) {
        name.removeFirst();
    }
    chopDotsAndSpaces(name);

    // The application opening the file is usually chosen by the extension.
    QString extension;
    if (const auto mediaType = metadata.mediaType(); mediaType && mediaType->isValid() && !mediaType->isDefault()) {
        const auto suffixes = mediaType->suffixes();
        const bool hasSuffix = std::ranges::any_of(suffixes, [&](const QString &suffix) {
            return name.endsWith(u'.' + suffix, Qt::CaseInsensitive);
        });
        if (!hasSuffix && !suffixes.isEmpty()) {
            extension = u'.' + mediaType->preferredSuffix();
        }
    }
    if (extension.isEmpty()) {
        if (const auto suffix = QFileInfo(name).suffix(); !suffix.isEmpty() && suffix.size() < name.size() - 1) {
            extension = u'.' + suffix;
            name.chop(extension.size());
        }
    }
    // a long "extension" is not one
    if (extension.toUtf8().size() > MaxFileNameSize / 2) {
        name += extension;
        extension.clear();
    }
    while (name.toUtf8().size() + extension.toUtf8().size() > MaxFileNameSize) {
        // whole code points
        name.chop(name.size() > 1 && name.back().isLowSurrogate() ? 2 : 1);
    }
    chopDotsAndSpaces(name);

    // device names on Windows, also with an extension
    static const QRegularExpression reservedName(u"^(con|prn|aux|nul|com[0-9¹²³]|lpt[0-9¹²³]|conin\\$|conout\\$) *(\\.|$)"_s,
                                                 QRegularExpression::CaseInsensitiveOption);
    if (reservedName.match(name).hasMatch()) {
        name.prepend(u'_');
    }
    if (name.isEmpty()) {
        name = u"file"_s;
    }

    QString filename = name + extension;
    if (isShellIntegrated(filename)) {
        filename += u".download"_s;
    }
    return filename;
}

void QXmpp::Private::markAsDownloaded(const QString &filePath)
{
#if defined(Q_OS_WIN)
    QFile zoneIdentifier(filePath + u":Zone.Identifier"_s);
    if (zoneIdentifier.open(QIODevice::WriteOnly)) {
        // the internet zone
        zoneIdentifier.write("[ZoneTransfer]\r\nZoneId=3\r\n");
    }
#elif defined(Q_OS_MACOS)
    const auto value = (u"0081;"_s + QString::number(QDateTime::currentSecsSinceEpoch(), 16) + u';' + QCoreApplication::applicationName() + u';').toUtf8();
    setxattr(QFile::encodeName(filePath).constData(), "com.apple.quarantine", value.constData(), size_t(value.size()), 0, 0);
#else
    Q_UNUSED(filePath)
#endif
}

// Incomplete downloads left e.g. after a crash are removed after this time without changes.
constexpr auto PartialFileLifetime = std::chrono::days(7);
constexpr int PartialFileNameLength = 16;

QString QXmpp::Private::createPartialFileName()
{
    return u'.' + generateSecureRandomName(PartialFileNameLength) + u".part"_s;
}

// Removes incomplete downloads in directory that have not been changed for PartialFileLifetime.
void QXmpp::Private::removeStalePartialFiles(const QDir &directory)
{
    static const QRegularExpression partialFileName(u"^\\.[0-9a-zA-Z]{%1}\\.part$"_s.arg(PartialFileNameLength));
    const auto expiry = QDateTime::currentDateTimeUtc().addSecs(-std::chrono::duration_cast<std::chrono::seconds>(PartialFileLifetime).count());
    const auto files = directory.entryInfoList({ u".*.part"_s }, QDir::Files | QDir::Hidden | QDir::NoSymLinks);
    for (const auto &file : files) {
        if (partialFileName.match(file.fileName()).hasMatch() && file.lastModified() < expiry) {
            QFile::remove(file.absoluteFilePath());
        }
    }
}

std::optional<QString> QXmpp::Private::moveToUniqueName(const QString &filePath, const QDir &directory, const QString &filename)
{
    const auto suffix = QFileInfo(filename).suffix();
    const auto extension = suffix.isEmpty() ? QString() : u'.' + suffix;
    const auto baseName = filename.chopped(extension.size());

    constexpr int MaxAttempts = 10000;
    for (int i = 0; i < MaxAttempts; i++) {
        const auto target = directory.absoluteFilePath(i == 0 ? filename : baseName + u" ("_s + QString::number(i) + u')' + extension);
        // QFile::rename() copies the file if renaming fails, which can write to the target of a
        // dangling symbolic link
        if (QFileInfo(target).isSymLink()) {
            continue;
        }
        // does not replace a file
        if (QFile::rename(filePath, target)) {
            return target;
        }
        if (!QFileInfo::exists(target)) {
            // the file name is not the reason
            return {};
        }
    }
    return {};
}

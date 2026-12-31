// SPDX-FileCopyrightText: 2026 Linus Jahn <lnj@kaidan.im>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#include "QXmppFileSharing_p.h"
#include "QXmppUtils_p.h"

using namespace QXmpp;
using namespace QXmpp::Private;

// The deprecated types only observe the jobs used by the new API.
QT_WARNING_DISABLE_DEPRECATED

/*!
    \class QXmppFileUpload
    \inmodule QXmpp
    \inheaderfile QXmppFileSharingManager.h

    \brief Provides progress of stateless file sharing uploads.

    \deprecated [1.18] Use QXmpp::FileSharing::Upload, returned by
    \l {QXmppFileSharingManager::uploadFile(const QString &, QXmpp::FileSharing::UploadEncryption, const QXmpp::FileSharing::UploadOptions &)}{uploadFile()}.

    \since QXmpp 1.5
*/

/*!
    \typealias QXmppFileUpload::FileResult

    Alias of QXmpp::FileSharing::Uploaded.
*/

/*!
    \typealias QXmppFileUpload::Result

    \brief Contains QXmpp::FileSharing::Uploaded (successfully finished), QXmpp::Cancelled (manually cancelled)
    or QXmppError (an error occurred while uploading).
*/

QXmppFileUpload::~QXmppFileUpload() = default;

/*! Returns the current progress between 0.0 and 1.0. */
float QXmppFileUpload::progress() const
{
    return calculateProgress(d->job->bytesSent, d->job->bytesTotal);
}

/*!
    \fn QXmppFileUpload::progressChanged()

    \brief Emitted when new bytes have been transferred.
*/

/*! \brief Cancels the file transfer. finished() will be emitted. */
void QXmppFileUpload::cancel()
{
    d->job->cancel();
}

/*! \brief Returns whether the file transfer is finished. */
bool QXmppFileUpload::isFinished() const
{
    return d->job->isFinished();
}

/*! \brief Returns the number of bytes that have been uploaded or downloaded. */
quint64 QXmppFileUpload::bytesTransferred() const
{
    return d->job->bytesSent;
}

/*! \brief Returns the number of bytes that totally need to be transferred. */
quint64 QXmppFileUpload::bytesTotal() const
{
    return d->job->bytesTotal;
}

/*!
    \brief Returns the result of the upload.

    The upload must be finished when calling this.
*/
QXmppFileUpload::Result QXmppFileUpload::result() const
{
    Q_ASSERT(d->job->isFinished());
    return d->job->result();
}

/*!
    \fn void QXmppFileUpload::finished()

    Emitted when the upload has finished.
*/

QXmppFileUpload::QXmppFileUpload()
    : d(std::make_unique<QXmppFileUploadPrivate>())
{
}

void QXmppFileUpload::reportFinished()
{
    Q_EMIT finished();
}

/*!
    \class QXmppFileDownload
    \inmodule QXmpp
    \inheaderfile QXmppFileSharingManager.h

    \brief Provides progress of stateless file sharing downloads.

    \deprecated [1.18] Use QXmpp::FileSharing::Download, returned by
    \l {QXmppFileSharingManager::downloadFile(const QXmppFileShare &, const QString &, const QXmpp::FileSharing::DownloadOptions &)}{downloadFile()}
    or QXmppFileSharingManager::downloadToDevice().

    \since QXmpp 1.5
*/

/*!
    \struct QXmppFileDownload::Downloaded
    \inmodule QXmpp
    \inheaderfile QXmppFileSharingManager.h

    Indicates that the file could be downloaded.
*/

/*!
    \variable QXmppFileDownload::Downloaded::hashVerificationResult

    Describes the result of the hash verification.
*/

/*!
    \typealias QXmppFileDownload::Result

    \brief Contains QXmppFileDownload::Downloaded (successfully finished), QXmpp::Cancelled
    (manually cancelled) or QXmppError (an error occurred while downloading).
*/

QXmppFileDownload::~QXmppFileDownload() = default;

/*! Returns the current progress between 0.0 and 1.0. */
float QXmppFileDownload::progress() const
{
    return calculateProgress(d->job->bytesReceived, d->job->bytesTotal);
}

/*!
    \fn void QXmppFileDownload::progressChanged()

    \brief Emitted when new bytes have been transferred.
*/

/*! \brief Cancels the file transfer. finished() will be emitted. */
void QXmppFileDownload::cancel()
{
    d->job->cancel();
}

/*! \brief Returns whether the file transfer is finished. */
bool QXmppFileDownload::isFinished() const
{
    return d->job->isFinished();
}

/*! \brief Returns the number of bytes that have been uploaded or downloaded. */
quint64 QXmppFileDownload::bytesTransferred() const
{
    return d->job->bytesReceived;
}

/*! \brief Returns the number of bytes that totally need to be transferred. */
quint64 QXmppFileDownload::bytesTotal() const
{
    return d->job->bytesTotal;
}

/*!
    \brief Returns the result of the download.

    The download must be finished when calling this.
*/
QXmppFileDownload::Result QXmppFileDownload::result() const
{
    Q_ASSERT(d->job->isFinished());
    return std::visit(
        overloaded {
            [](FileSharing::Integrity integrity) -> Result {
                return Downloaded { integrity == FileSharing::Integrity::HashVerified ? HashVerified : NoStrongHashes };
            },
            [](const Cancelled &cancelled) -> Result { return cancelled; },
            [](const QXmppError &error) -> Result { return error; },
        },
        d->job->result());
}

/*!
    \fn void QXmppFileDownload::finished()

    Emitted when the download has finished.
*/

QXmppFileDownload::QXmppFileDownload()
    : d(std::make_unique<QXmppFileDownloadPrivate>())
{
}

void QXmppFileDownload::reportProgress(quint64, quint64)
{
    Q_EMIT progressChanged();
}

void QXmppFileDownload::reportFinished(Result)
{
    Q_EMIT finished();
}

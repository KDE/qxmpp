// SPDX-FileCopyrightText: 2026 Linus Jahn <lnj@kaidan.im>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#ifndef QXMPPFILESHARING_P_H
#define QXMPPFILESHARING_P_H

#include "QXmppFileMetadata.h"
#include "QXmppFileShare.h"
#include "QXmppFileSharingManager.h"
#include "QXmppFileSharingProvider.h"
#include "QXmppHashing_p.h"
#include "QXmppMessage.h"
#include "QXmppVisitHelper_p.h"

#include "Async.h"

#include <any>
#include <deque>
#include <functional>
#include <memory>
#include <optional>
#include <variant>
#include <vector>

#include <QBuffer>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFuture>
#include <QPointer>
#include <QProperty>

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

// Errors with QXmpp::FileSharing::TransferError, see QXmppFileSharingHandles.cpp
QXmppError withTransferError(QXmppError &&error);
QXmppError makeTransferError(QString description, FileSharing::TransferError::Type type);
FileSharing::TransferError toTransferError(QXmppError &&error);
FileSharing::TransferError toMessageTransferError(QXmppError &&error);

// The message that messages attaching sources refer to (XEP-0367)
struct AttachReference {
    QString to;
    bool groupChat = false;
    // The ID to attach to (XEP-0367, Business Rules): the stanza ID assigned by the group chat for
    // groupchat messages, otherwise the origin ID or the stanza's ID, see attachToId(). Empty if a
    // group chat has not assigned a stanza ID to the message.
    QString id;
};

// The ID that messages attached to a message refer to (XEP-0367, Business Rules): the stanza ID
// assigned by the group chat for groupchat messages, otherwise the origin ID or the stanza's ID.
// Empty if a groupchat message has no stanza ID of the group chat.
// Sources of a correction (XEP-0308) are attached to the corrected message, which receivers refer
// to: its ID in other chats. The stanza ID that a group chat assigned to it is unknown here.
// See QXmppFileSharingHandles.cpp.
QString attachToId(const QXmppMessage &message);

// Runs jobs in the order they are added, with a limited number of them at the same time.
class JobQueue : public std::enable_shared_from_this<JobQueue>
{
public:
    // Jobs left in the queue when it or the context is destroyed are not run.
    JobQueue(QObject *context, std::size_t limit) : m_context(context), m_limit(limit) { }

    // Held while a job is running, the next job is started once it is released or destroyed.
    class Slot
    {
    public:
        explicit Slot(std::weak_ptr<JobQueue> queue) : m_queue(std::move(queue)) { }
        ~Slot() { release(); }
        Slot(const Slot &) = delete;
        Slot &operator=(const Slot &) = delete;

        // The next job is started via the event loop, after the handlers of the released job's
        // result, e.g. cancelling the other jobs.
        void release()
        {
            if (auto queue = std::exchange(m_queue, {}).lock()) {
                queue->m_running--;
                later(queue->m_context, [weakQueue = queue->weak_from_this()] {
                    if (auto queue = weakQueue.lock()) {
                        queue->startJobs();
                    }
                });
            }
        }

    private:
        std::weak_ptr<JobQueue> m_queue;
    };
    using Job = std::function<void(std::shared_ptr<Slot>)>;

    void add(Job &&job)
    {
        m_jobs.push_back(std::move(job));
        startJobs();
    }

private:
    void startJobs()
    {
        while (m_running < m_limit && !m_jobs.empty()) {
            auto job = std::move(m_jobs.front());
            m_jobs.pop_front();
            m_running++;
            job(std::make_shared<Slot>(weak_from_this()));
        }
    }

    QObject *m_context;
    std::deque<Job> m_jobs;
    std::size_t m_limit;
    std::size_t m_running = 0;
};

using JobHandlers = std::vector<std::function<void()>>;

inline void notifyHandlers(const JobHandlers &handlers)
{
    // a handler may add handlers
    const auto copy = handlers;
    for (const auto &handler : copy) {
        handler();
    }
}

// Hashes a file, generates its metadata and uploads it. The deprecated QXmppFileUpload and the
// handles of uploads and of files being sent only observe it.
class UploadJob : public std::enable_shared_from_this<UploadJob>
{
public:
    using Result = std::variant<FileSharing::Uploaded, Cancelled, QXmppError>;

    ~UploadJob() { m_hashesFuture.cancel(); }

    // Set before starting the job.
    QXmppFileMetadata metadata;
    QString filePath;
    // the name of the file in the URL, see QXmppFileSharingManager::setUploadFilename()
    QString uploadFilename;
    // the file before uploading it, to detect changes while uploading it
    qint64 fileSize = 0;
    QDateTime fileModified;
    // the metadata of the file in a message sent before, which the file must still match
    std::optional<QXmppFileMetadata> sentMetadata;

    // the data of the thumbnails in the metadata
    QXmppBitsOfBinaryDataList dataBlobs;
    quint64 bytesSent = 0;
    quint64 bytesTotal = 0;

    // Called when the progress changes, when the file is being uploaded (not only queued), when the
    // metadata including the hashes is ready (the file may still be uploaded) and when the job has
    // finished. They are removed once the job has finished.
    JobHandlers progressHandlers;
    JobHandlers startedHandlers;
    JobHandlers metadataReadyHandlers;
    JobHandlers finishedHandlers;

    bool isFinished() const { return m_result.has_value(); }
    // The job must be finished when calling this.
    const Result &result() const { return *m_result; }
    bool isStarted() const { return m_transfer != Transfer::Queued; }
    bool isMetadataReady() const { return m_hashed && (m_metadata == Metadata::Generated || m_metadata == Metadata::TimedOut); }

    void start(QXmppFileSharingManagerPrivate &manager, std::shared_ptr<QXmppFileSharingProvider> provider);
    void cancel();
    void fail(QXmppError &&error)
    {
        m_error = std::move(error);
        finish();
    }

private:
    enum class Metadata {
        Queued,
        // the handlers of QXmpp::FileSharing::GenerateMetadata are running
        Generating,
        // also if it is not generated, since it has been sent already
        Generated,
        // not waited for anymore
        TimedOut,
    };
    enum class Transfer {
        Queued,
        Uploading,
        // the metadata may still be generated
        Uploaded,
    };

    void startTransfer(std::shared_ptr<QXmppFileSharingProvider> provider, std::shared_ptr<JobQueue::Slot> slot);
    void onHashed(std::variant<std::vector<QXmppHash>, Cancelled, QXmppError> &&result);
    void onMetadataGenerated(const FileSharing::MetadataRequest &request);
    void onUploaded(QXmppFileSharingProvider::UploadResult &&result);
    void onMetadataChanged();
    void startMetadataTimeoutIfDue();
    void finishSuccessfully();
    void finish();

    QPointer<QXmppFileSharingManager> m_manager;
    std::chrono::milliseconds m_metadataTimeout {};
    std::shared_ptr<QXmppFileSharingProvider::Upload> m_providerUpload;
    QFuture<HashingResultPtr> m_hashesFuture;
    // held while uploading, or generating the metadata
    std::shared_ptr<JobQueue::Slot> m_uploadSlot;
    std::shared_ptr<JobQueue::Slot> m_metadataSlot;
    std::any m_source;
    bool m_hashed = false;
    Metadata m_metadata = Metadata::Queued;
    Transfer m_transfer = Transfer::Queued;
    bool m_metadataTimeoutStarted = false;
    // The provider may report an error for the aborted upload, which is cancelled nevertheless.
    bool m_cancelled = false;
    std::optional<QXmppError> m_error;
    std::optional<Result> m_result;
};

// Downloads a file from one source and verifies it. The deprecated QXmppFileDownload and
// QXmpp::FileSharing::Download only observe it.
class DownloadJob
{
public:
    using Result = std::variant<FileSharing::Integrity, Cancelled, QXmppError>;

    quint64 bytesReceived = 0;
    quint64 bytesTotal = 0;
    std::shared_ptr<QXmppFileSharingProvider::Download> providerDownload;
    // removed once the job has finished
    JobHandlers progressHandlers;
    JobHandlers finishedHandlers;

    bool isFinished() const { return m_result.has_value(); }
    // The job must be finished when calling this.
    const Result &result() const { return *m_result; }

    void cancel()
    {
        // finishing the download releases the provider's download
        if (auto download = providerDownload) {
            download->cancel();
        }
    }
    void reportProgress(quint64 received, quint64 total)
    {
        bytesReceived = received;
        bytesTotal = total;
        notifyHandlers(progressHandlers);
    }
    void finish(Result &&result)
    {
        if (isFinished()) {
            return;
        }
        m_result = std::move(result);
        progressHandlers.clear();
        notifyHandlers(std::exchange(finishedHandlers, {}));
    }

private:
    std::optional<Result> m_result;
};

}  // namespace QXmpp::Private

class QXmppFileUploadPrivate
{
public:
    std::shared_ptr<QXmpp::Private::UploadJob> job;
};

class QXmppFileDownloadPrivate
{
public:
    std::shared_ptr<QXmpp::Private::DownloadJob> job;
};

struct QXmpp::FileSharing::SendingFile::Data {
    QProperty<quint64> bytesTransferred { 0 };
    QProperty<quint64> bytesTotal { 0 };
    QProperty<std::optional<FileSharing::Uploaded>> uploaded;
    QProperty<State> state { State::Queued };
    std::optional<TransferError> error;
    // input
    QString filePath;
    std::optional<QString> description;
    std::optional<QString> filename;
    std::optional<QXmppFileShare::Disposition> disposition;
    // the metadata of the file in the message sent before by attachSources()
    std::optional<QXmppFileMetadata> sentMetadata;
    // referenced by the message attaching the sources
    QString id;
    // set while uploading and afterwards
    std::shared_ptr<Private::UploadJob> upload;
    // cancelled via SendingFile::cancel()
    bool cancelled = false;
    // the sources are being sent, so the file can not be cancelled anymore
    bool sourcesSending = false;
    // the message that attached the sources, see SendingFile::sourcesMessageId()
    QString sourcesMessageId;
    // implements SendingFile::cancel(), set while the files are being sent
    std::function<bool()> cancel;

    void finish(State value, std::optional<TransferError> &&newError = {})
    {
        if (state.value() != State::Queued && state.value() != State::Uploading && state.value() != State::Uploaded) {
            return;
        }
        error = std::move(newError);
        state = value;
    }

    void finish(State value, QXmppError &&newError) { finish(value, Private::toTransferError(std::move(newError))); }
};

struct QXmpp::FileSharing::Sending::Data {
    QProperty<State> state { State::Uploading };
    // instead of the one of the manager, see SendOptions
    std::optional<UploadFilename> uploadFilename;
    QList<SendingFile> files;
    Private::SharedResult<Result> result;
    Private::SharedResult<std::optional<Messages::Sent>> sentMessage;
    bool cancelled = false;
    // finish() has been called, its handlers may still be running
    bool finished = false;
    // the message with the files is being sent or has been sent
    bool messageStarted = false;
    // the message with the files as it has been passed to the client
    std::optional<QXmppMessage> preparedMessage;
    // the delivery of the message has not been confirmed
    bool unconfirmed = false;

    void finishMessage(std::optional<Messages::Sent> &&value) { sentMessage.finish(std::move(value)); }

    void finish(QXmppError &&error) { finish(Result(Private::toTransferError(std::move(error)))); }

    void finish(Result &&value)
    {
        if (std::exchange(finished, true)) {
            return;
        }
        // The states are set before the results are reported, so handlers of the results see them.
        // Files that have not failed themselves get the error of the result.
        for (const auto &file : std::as_const(files)) {
            std::visit(
                Private::overloaded {
                    // all files have been finished before
                    [](const FilesSent &) {},
                    [](const FilesPartiallySent &) {},
                    [&](const Cancelled &) { file.d->finish(SendingFile::State::Cancelled); },
                    [&](const TransferError &error) { file.d->finish(SendingFile::State::Failed, TransferError(error)); },
                },
                value);
        }
        // Not needed anymore. Their results do not change the states set above.
        for (const auto &file : std::as_const(files)) {
            if (file.d->upload && !file.d->upload->isFinished()) {
                file.d->upload->cancel();
            }
        }
        const auto newState = std::visit(
            Private::overloaded {
                [](const FilesSent &) { return State::Sent; },
                [](const FilesPartiallySent &) { return State::PartiallySent; },
                [](const Cancelled &) { return State::Cancelled; },
                [](const TransferError &) { return State::Failed; },
            },
            value);
        state = newState;
        // e.g. for attachSources() or if the message could not be sent
        if (!sentMessage.get()) {
            finishMessage(std::nullopt);
        }
        result.finish(std::move(value));
    }
};

struct QXmpp::FileSharing::Download::Data {
    QProperty<State> state { State::Queued };
    QProperty<quint64> bytesTransferred { 0 };
    QProperty<quint64> bytesTotal { 0 };
    Private::SharedResult<Result> result;
    std::optional<quint64> maxSize;
    std::optional<quint64> maxSizeIfUnknown;
    bool rejectLocalNetwork = false;
    // reported if no other source is available
    std::optional<QXmppError> localNetworkError;
    // name and directory of the resulting file
    QDir directory;
    QString filename;
    // used until the file is complete
    QString partialFilePath;
    // the device of downloadToDevice() and its position before downloading
    std::unique_ptr<QIODevice> output;
    qint64 outputStart = 0;
    // data has been written into the device, so another attempt needs to start again
    bool outputUsed = false;
    std::function<void()> cancelTransfer;
    // held while downloading, not while waiting for other downloads
    std::shared_ptr<Private::JobQueue::Slot> slot;
    // downloads started again since they could not be continued
    int restarts = 0;
    bool cancelled = false;

    ~Data() { removePartialFile(); }

    bool cancel()
    {
        if (result.get() || cancelled) {
            return false;
        }
        cancelled = true;
        // The partial file is removed afterwards, it must have been closed, e.g. on Windows.
        if (auto transfer = std::exchange(cancelTransfer, {})) {
            transfer();
        }
        finish(Cancelled());
        return true;
    }

    // Removes data written into the device of downloadToDevice(), unverified data must not stay.
    bool resetOutput()
    {
        if (!output || !outputUsed) {
            return true;
        }
        if (output->isSequential() || !output->seek(outputStart)) {
            return false;
        }
        if (auto *file = qobject_cast<QFile *>(output.get())) {
            return file->resize(outputStart);
        }
        if (auto *buffer = qobject_cast<QBuffer *>(output.get())) {
            buffer->buffer().truncate(outputStart);
        }
        return true;
    }

    void removePartialFile()
    {
        if (!partialFilePath.isEmpty()) {
            QFile::remove(partialFilePath);
        }
    }

    void finish(Result &&value)
    {
        if (result.get()) {
            return;
        }
        if (!std::holds_alternative<Downloaded>(value)) {
            removePartialFile();
            resetOutput();
        }
        // e.g. a QFile is closed before the result is reported
        output.reset();
        // the next download starts once the file has been closed and removed
        if (auto downloadSlot = std::exchange(slot, {})) {
            downloadSlot->release();
        }
        state = std::visit(
            Private::overloaded {
                [](const Downloaded &) { return State::Finished; },
                [](const Cancelled &) { return State::Cancelled; },
                [](const TransferError &) { return State::Failed; },
            },
            value);
        result.finish(std::move(value));
    }

    void finish(QXmppError &&error) { finish(Result(Private::toTransferError(std::move(error)))); }
};

struct QXmpp::FileSharing::Upload::Data {
    QProperty<State> state { State::Queued };
    QProperty<quint64> bytesTransferred { 0 };
    QProperty<quint64> bytesTotal { 0 };
    Private::SharedResult<Result> result;
    std::shared_ptr<Private::UploadJob> upload;

    void finish(Result &&value)
    {
        if (result.get()) {
            return;
        }
        state = std::visit(
            Private::overloaded {
                [](const FileSharing::Uploaded &) { return State::Finished; },
                [](const Cancelled &) { return State::Cancelled; },
                [](const TransferError &) { return State::Failed; },
            },
            value);
        result.finish(std::move(value));
    }

    void finish(QXmppError &&error) { finish(Result(Private::toTransferError(std::move(error)))); }
};

#endif  // QXMPPFILESHARING_P_H

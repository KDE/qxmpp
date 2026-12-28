// SPDX-FileCopyrightText: 2022 Linus Jahn <lnj@kaidan.im>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#include "QXmppHash.h"
#include "QXmppHashing_p.h"

#include "Async.h"
#ifdef WITH_ENCRYPTION
#include "Crypto.h"
#endif
#include "StringLiterals.h"

#include <algorithm>
#include <atomic>
#include <functional>
#include <mutex>
#include <variant>
#include <vector>

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QFile>
#include <QFuture>
#include <QIODevice>
#include <QPromise>
#include <QThreadPool>

#ifndef WITH_ENCRYPTION
// Only used with encryption, but needed for destroying a Hasher.
namespace QXmpp::Private::Crypto {
class DigestContext
{
};
}  // namespace QXmpp::Private::Crypto
#endif

using namespace QXmpp;
using namespace QXmpp::Private;

constexpr qint64 BUFFER_SIZE = 128 * 1024;

// Hashing is limited by the CPU, so more threads would only slow down the application. With a
// second thread, small files do not always have to wait for a large one.
constexpr int THREAD_COUNT = 2;
constexpr int STOP_TIMEOUT_MS = 1000;

std::optional<QCryptographicHash::Algorithm> QXmpp::Private::toQCryptographicHashAlgorithm(HashAlgorithm algorithm)
{
    switch (algorithm) {
    case HashAlgorithm::Unknown:
    case HashAlgorithm::Md2:
    case HashAlgorithm::Shake128:
    case HashAlgorithm::Shake256:
        return {};
    case HashAlgorithm::Md5:
        return QCryptographicHash::Md5;
    case HashAlgorithm::Sha1:
        return QCryptographicHash::Sha1;
    case HashAlgorithm::Sha224:
        return QCryptographicHash::Sha224;
    case HashAlgorithm::Sha256:
        return QCryptographicHash::Sha256;
    case HashAlgorithm::Sha384:
        return QCryptographicHash::Sha384;
    case HashAlgorithm::Sha512:
        return QCryptographicHash::Sha512;
    case HashAlgorithm::Sha3_256:
        return QCryptographicHash::Sha3_256;
    case HashAlgorithm::Sha3_512:
        return QCryptographicHash::Sha3_512;
    case HashAlgorithm::Blake2b_256:
        return QCryptographicHash::Blake2b_256;
    case HashAlgorithm::Blake2b_512:
        return QCryptographicHash::Blake2b_512;
    }
    return {};
}

bool QXmpp::Private::isHashingAlgorithmSecure(HashAlgorithm algorithm)
{
    switch (algorithm) {
    case HashAlgorithm::Unknown:
    case HashAlgorithm::Md2:
    case HashAlgorithm::Md5:
    case HashAlgorithm::Shake128:
    case HashAlgorithm::Shake256:
    case HashAlgorithm::Sha1:
        return false;
    case HashAlgorithm::Sha224:
    case HashAlgorithm::Sha256:
    case HashAlgorithm::Sha384:
    case HashAlgorithm::Sha512:
    case HashAlgorithm::Sha3_256:
    case HashAlgorithm::Sha3_512:
    case HashAlgorithm::Blake2b_256:
    case HashAlgorithm::Blake2b_512:
        return true;
    }
    return false;
}

uint16_t QXmpp::Private::hashPriority(HashAlgorithm algorithm)
{
    switch (algorithm) {
    case HashAlgorithm::Unknown:
        return 0;
    case HashAlgorithm::Md2:
        return 1;
    case HashAlgorithm::Md5:
        return 2;
    case HashAlgorithm::Shake128:
        return 3;
    case HashAlgorithm::Shake256:
        return 4;
    case HashAlgorithm::Sha1:
        return 5;
    case HashAlgorithm::Sha224:
        return 6;
    case HashAlgorithm::Sha256:
        return 7;
    case HashAlgorithm::Sha384:
        return 8;
    case HashAlgorithm::Sha512:
        return 9;
    // prefer BLAKE2 over SHA3 because BLAKE2 is faster
    // prefer 512 bits over 256 bits
    case HashAlgorithm::Sha3_256:
        return 10;
    case HashAlgorithm::Blake2b_256:
        return 11;
    case HashAlgorithm::Sha3_512:
        return 12;
    case HashAlgorithm::Blake2b_512:
        return 13;
    }
    return 0;
}

auto makeReadyResult(HashVerificationResult::Result result, std::unique_ptr<QIODevice> data)
{
    return makeReadyFuture<HashVerificationResultPtr>(std::make_shared<HashVerificationResult>(result, std::move(data)));
}

namespace {

// Hashing large files takes long, so it must not block the global thread pool.
class HashingThreadPool
{
public:
    HashingThreadPool()
        : m_pool(createPool())
    {
    }
    ~HashingThreadPool()
    {
        qRemovePostRoutine(&stopInstance);
        stop();
    }

    static HashingThreadPool &instance()
    {
        static HashingThreadPool pool;
        return pool;
    }

    // The job must return soon after the flag is set.
    void start(std::function<void(const std::atomic<bool> &stopped)> &&job)
    {
        std::lock_guard locker(m_mutex);
        // the routines are only called once and an application may be created again
        if (!m_postRoutineAdded && QCoreApplication::instance()) {
            m_postRoutineAdded = true;
            qAddPostRoutine(&stopInstance);
        }
        m_pool->start([job = std::move(job), stopped = m_stopped] {
            job(*stopped);
        });
    }

private:
    static std::unique_ptr<QThreadPool> createPool()
    {
        auto pool = std::make_unique<QThreadPool>();
        pool->setMaxThreadCount(THREAD_COUNT);
        return pool;
    }

    static void stopInstance() { instance().stop(); }

    // Cancels all jobs, so the application can exit without waiting for large files. Jobs started
    // afterwards use a new pool.
    void stop()
    {
        std::unique_ptr<QThreadPool> pool;
        {
            std::lock_guard locker(m_mutex);
            *m_stopped = true;
            m_stopped = std::make_shared<std::atomic<bool>>(false);
            m_postRoutineAdded = false;
            pool = std::exchange(m_pool, createPool());
        }

        // Reading from a device can block, e.g. on a network file system. Such a thread is
        // abandoned instead of blocking the exit of the application.
        if (!pool->waitForDone(STOP_TIMEOUT_MS)) {
            // never destroyed, that would wait for the thread
            static auto *abandonedPools = new std::vector<std::unique_ptr<QThreadPool>>;
            std::lock_guard locker(m_mutex);
            abandonedPools->push_back(std::move(pool));
        }
    }

    std::mutex m_mutex;
    bool m_postRoutineAdded = false;
    std::shared_ptr<std::atomic<bool>> m_stopped = std::make_shared<std::atomic<bool>>(false);
    std::unique_ptr<QThreadPool> m_pool;
};

}  // namespace

QXmpp::Private::Hasher::Hasher(HashAlgorithm algorithm)
{
#ifdef WITH_ENCRYPTION
    if (Crypto::DigestContext::isSupported(algorithm)) {
        m_digest = std::make_unique<Crypto::DigestContext>(algorithm);
        return;
    }
#endif
    if (const auto qtAlgorithm = toQCryptographicHashAlgorithm(algorithm)) {
        m_qtHash = std::make_unique<QCryptographicHash>(*qtAlgorithm);
    }
}

QXmpp::Private::Hasher::~Hasher() = default;
QXmpp::Private::Hasher::Hasher(Hasher &&) noexcept = default;
QXmpp::Private::Hasher &QXmpp::Private::Hasher::operator=(Hasher &&) noexcept = default;

void QXmpp::Private::Hasher::addData(QByteArrayView data)
{
#ifdef WITH_ENCRYPTION
    if (m_digest) {
        m_digest->addData(data);
        return;
    }
#endif
    if (m_qtHash) {
        m_qtHash->addData(data);
    }
}

QByteArray QXmpp::Private::Hasher::result()
{
#ifdef WITH_ENCRYPTION
    if (m_digest) {
        return m_digest->result();
    }
#endif
    return m_qtHash ? m_qtHash->result() : QByteArray();
}

// Reads the data once and calculates all hashes at the same time.
template<typename IsCancelled>
static HashingResult::Result hashDevice(QIODevice &device, const std::vector<HashAlgorithm> &algorithms, IsCancelled isCancelled)
{
    // opened only now, so files waiting for a thread are not open
    if (auto *file = dynamic_cast<QFile *>(&device); file && !file->isOpen() && !file->open(QIODevice::ReadOnly)) {
        return QXmppError::fromFileDevice(*file);
    }
    if (!device.isOpen() || !device.isReadable()) {
        return QXmppError { u"Input data is not opened for reading."_s, {} };
    }
    if (!device.isSequential() && !device.seek(0)) {
        return QXmppError::fromIoDevice(device);
    }

    std::vector<Hasher> hashers;
    hashers.reserve(algorithms.size());
    for (auto algorithm : algorithms) {
        hashers.emplace_back(algorithm);
    }

    QByteArray buffer(BUFFER_SIZE, Qt::Uninitialized);
    while (true) {
        if (isCancelled()) {
            return Cancelled();
        }

        const auto size = device.read(buffer.data(), buffer.size());
        if (size < 0) {
            return QXmppError::fromIoDevice(device);
        }
        if (size == 0) {
            // e.g. files of some file systems report a wrong size
            if (!device.atEnd()) {
                return QXmppError { u"The input data is shorter than its size."_s, {} };
            }
            break;
        }

        for (auto &hasher : hashers) {
            hasher.addData(QByteArrayView(buffer.constData(), size));
        }
    }

    std::vector<QXmppHash> hashes;
    hashes.reserve(hashers.size());
    for (std::size_t i = 0; i < hashers.size(); i++) {
        QXmppHash hash;
        hash.setAlgorithm(algorithms[i]);
        hash.setHash(hashers[i].result());
        if (hash.hash().isEmpty()) {
            return QXmppError { u"The hash could not be calculated."_s, {} };
        }
        hashes.push_back(std::move(hash));
    }
    return hashes;
}

template<typename Result, typename Convert>
static QFuture<Result> hashInBackground(std::unique_ptr<QIODevice> data, std::vector<HashAlgorithm> algorithms, Convert convert)
{
    struct Job {
        QPromise<Result> promise;
        std::unique_ptr<QIODevice> data;
        std::vector<HashAlgorithm> algorithms;
        Convert convert;
    };

    // the device is used and possibly deleted by another thread, it does not need event processing
    data->setParent(nullptr);
    data->moveToThread(nullptr);

    // QThreadPool requires copyable functions before Qt 6.6
    auto job = std::make_shared<Job>(Job { {}, std::move(data), std::move(algorithms), std::move(convert) });
    job->promise.start();

    HashingThreadPool::instance().start([job](const std::atomic<bool> &stopped) {
        auto result = hashDevice(*job->data, job->algorithms, [&] {
            return job->promise.isCanceled() || stopped;
        });
        job->promise.addResult(job->convert(HashingResult(std::move(result), std::move(job->data))));
        job->promise.finish();
    });
    return job->promise.future();
}

QFuture<HashingResultPtr> QXmpp::Private::calculateHashes(std::unique_ptr<QIODevice> data, std::vector<HashAlgorithm> algorithms)
{
    return hashInBackground<HashingResultPtr>(std::move(data), std::move(algorithms), [](HashingResult &&result) {
        return std::make_shared<HashingResult>(std::move(result));
    });
}

QFuture<HashVerificationResultPtr> QXmpp::Private::verifyHashes(std::unique_ptr<QIODevice> data, std::vector<QXmppHash> hashes)
{
    // filter out invalid hashes and insecure
    auto isInvalid = [](const auto &hash) {
        return hash.hash().isEmpty() || !isHashingAlgorithmSecure(hash.algorithm());
    };
    hashes.erase(std::remove_if(hashes.begin(), hashes.end(), isInvalid), hashes.end());

    if (hashes.empty()) {
        return makeReadyResult(HashVerificationResult::NoStrongHashes(), std::move(data));
    }

    std::sort(hashes.begin(), hashes.end(), [](const auto &a, const auto &b) {
        return hashPriority(a.algorithm()) < hashPriority(b.algorithm());
    });

    auto expected = hashes.back();

    auto verifyResult = [](auto &result, auto &expected) -> HashVerificationResult::Result {
        if (auto actualHashes = std::get_if<std::vector<QXmppHash>>(&result)) {
            Q_ASSERT(!actualHashes->empty());
            if (actualHashes->front().hash() == expected.hash()) {
                return HashVerificationResult::Verified();
            }
            return HashVerificationResult::NotMatching();
        } else if (std::holds_alternative<Cancelled>(result)) {
            return Cancelled();
        }
        return std::get<QXmppError>(std::move(result));
    };

    return hashInBackground<HashVerificationResultPtr>(std::move(data), { expected.algorithm() }, [expected, verifyResult](HashingResult &&hashingResult) {
        auto &[result, data] = hashingResult;
        return std::make_shared<HashVerificationResult>(verifyResult(result, expected), std::move(data));
    });
}

// SPDX-FileCopyrightText: 2023 Linus Jahn <lnj@kaidan.im>
// SPDX-FileCopyrightText: 2024 Filipe Azevedo <pasnox@gmail.com>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#ifndef QXMPPACCOUNTMIGRATIONMANAGER_H
#define QXMPPACCOUNTMIGRATIONMANAGER_H

#include "QXmppAsync_p.h"
#include "QXmppClientExtension.h"
#include "QXmppError.h"
#include "QXmppTask.h"

#include <any>
#include <memory>
#include <typeindex>
#include <unordered_map>

class QXmppAccountMigrationManager;
struct QXmppAccountMigrationManagerPrivate;
struct QXmppExportDataPrivate;

namespace QXmpp::AccountMigration {
class ExportContext;
}

class QXMPP_EXPORT QXmppExportData
{
public:
    template<typename T = QXmpp::Success>
    using Result = std::variant<T, QXmppError>;

    enum class Format {
        QXmpp,
        Xep0227,
    };

    QXmppExportData();
    QXMPP_PRIVATE_DECLARE_RULE_OF_SIX(QXmppExportData)

    static std::variant<QXmppExportData, QXmppError> fromDom(const QDomElement &);
#if QXMPP_DEPRECATED_SINCE(1, 17)
    [[deprecated("Use toXml(QXmlStreamWriter *, Format)")]]
    void toXml(QXmlStreamWriter *) const;
#endif
    void toXml(QXmlStreamWriter *, Format format) const;

    const QString &accountJid() const;
    void setAccountJid(const QString &jid);

    template<typename T>
    std::optional<T> extension() const
    {
        const auto it = extensions().find(std::type_index(typeid(T)));
        return it != extensions().cend() ? std::any_cast<T>(it->second) : std::optional<T>();
    }

    template<typename T>
    void setExtension(T &&value)
    {
        Q_ASSERT(isExtensionRegistered<T>());
        setExtension(std::any(std::move(value)));
    }

    template<typename T>
    using ExtensionParser = Result<T> (*)(const QDomElement &);
    template<typename T>
    using ExtensionSerializer = void (*)(const T &, QXmlStreamWriter &);

    template<typename T, ExtensionParser<T> parse, ExtensionSerializer<T> serialize>
    static void registerExtension(QStringView tagName, QStringView xmlns)
    {
        registerExtension<T, parse, serialize>(Format::QXmpp, tagName, xmlns);
    }

    template<typename T, ExtensionParser<T> parse, ExtensionSerializer<T> serialize>
    static void registerExtension(Format format, QStringView tagName, QStringView xmlns)
    {
        using namespace QXmpp::Private;
        using AnyParser = ExtensionParser<std::any>;
        using AnySerializer = ExtensionSerializer<std::any>;

        AnyParser parseAny = [](const QDomElement &el) {
            return std::visit(overloaded {
                                  [](T data) -> Result<std::any> { return std::move(data); },
                                  [](QXmppError e) -> Result<std::any> { return std::move(e); },
                              },
                              parse(el));
        };

        AnySerializer serializeAny = [](const std::any &data, QXmlStreamWriter &w) {
            return std::invoke(serialize, std::any_cast<const T &>(data), w);
        };

        registerExtensionInternal(format, std::type_index(typeid(T)), parseAny, serializeAny, tagName, xmlns);
    }

    template<typename T>
    static bool isExtensionRegistered() { return isExtensionRegistered(std::type_index(typeid(T))); }

private:
    friend class QXmppAccountMigrationManager;
    friend class QXmpp::AccountMigration::ExportContext;
    friend class tst_QXmppAccountMigrationManager;

    const std::unordered_map<std::type_index, std::any> &extensions() const;
    void setExtension(std::any value);

    static void registerExtensionInternal(Format, std::type_index, ExtensionParser<std::any>, ExtensionSerializer<std::any>, QStringView tagName, QStringView xmlns);
    static bool isExtensionRegistered(std::type_index);

    QSharedDataPointer<QXmppExportDataPrivate> d;
};

namespace QXmpp::AccountMigration {

namespace Private {
struct ContextData;
}

class QXMPP_EXPORT ExportContext
{
public:
    template<typename T>
    void addTask(QXmppTask<QXmpp::Result<T>> task)
    {
        Q_ASSERT(QXmppExportData::isExtensionRegistered<T>());
        addTaskInternal(storeExtension(std::move(task), *this));
    }

    void reportError(QXmppError error);

private:
    friend class ::QXmppAccountMigrationManager;
    friend struct ::QXmppAccountMigrationManagerPrivate;

    explicit ExportContext(std::shared_ptr<Private::ContextData> d);

    template<typename T>
    static QXmppTask<QXmpp::Result<>> storeExtension(QXmppTask<QXmpp::Result<T>> task, ExportContext context)
    {
        auto result = co_await task;
        if (QXmpp::hasError(result)) {
            co_return QXmpp::getError(std::move(result));
        }
        context.setExtension(std::any(QXmpp::getValue(std::move(result))));
        co_return QXmpp::Success();
    }

    void addTaskInternal(QXmppTask<QXmpp::Result<>> task);
    void setExtension(std::any value);

    std::shared_ptr<Private::ContextData> d;
};

class QXMPP_EXPORT ImportContext
{
public:
    const QXmppExportData &data() const;

    void addTask(QXmppTask<QXmpp::Result<>> task);
    void reportError(QXmppError error);

private:
    friend class ::QXmppAccountMigrationManager;

    explicit ImportContext(std::shared_ptr<Private::ContextData> d);

    std::shared_ptr<Private::ContextData> d;
};

struct Export {
    static constexpr QStringView Name = u"org.qxmpp.account-migration.export";
    using Signature = void(ExportContext &context);
};

struct Import {
    static constexpr QStringView Name = u"org.qxmpp.account-migration.import";
    using Signature = void(ImportContext &context);
};

}  // namespace QXmpp::AccountMigration

class QXMPP_EXPORT QXmppAccountMigrationManager : public QXmppClientExtension
{
    Q_OBJECT

    friend struct QXmppAccountMigrationManagerPrivate;

public:
    template<typename T = QXmpp::Success>
    using Result = std::variant<T, QXmppError>;

    QXmppAccountMigrationManager();
    ~QXmppAccountMigrationManager() override;

    QXmppTask<Result<>> importData(const QXmppExportData &account);
    QXmppTask<Result<QXmppExportData>> exportData();

#if QXMPP_DEPRECATED_SINCE(1, 18)
    template<typename DataType, typename ImportFunc, typename ExportFunc>
    [[deprecated("Use the hooks QXmpp::AccountMigration::Import and Export")]]
    void registerExportData(ImportFunc importFunc, ExportFunc exportFunc);

    template<typename DataType>
    [[deprecated("Use the hooks QXmpp::AccountMigration::Import and Export")]]
    void unregisterExportData();
#endif

    Q_SIGNAL void errorOccurred(const QXmppError &error);

private:
    void registerMigrationDataInternal(std::type_index dataType, std::function<QXmppTask<Result<>>(std::any)>, std::function<QXmppTask<Result<std::any>>()>);
    void unregisterMigrationDataInternal(std::type_index dataType);

    std::unique_ptr<QXmppAccountMigrationManagerPrivate> d;
};

#if QXMPP_DEPRECATED_SINCE(1, 18)
template<typename DataType, typename ImportFunc, typename ExportFunc>
void QXmppAccountMigrationManager::registerExportData(ImportFunc importFunc, ExportFunc exportFunc)
{
    using namespace QXmpp::Private;

    static_assert(std::is_constructible_v<std::function<QXmppTask<Result<>>(const DataType &)>, ImportFunc>);
    static_assert(std::is_constructible_v<std::function<QXmppTask<Result<DataType>>()>, ExportFunc>);
    static_assert(std::is_invocable_v<ImportFunc, const DataType &>);
    static_assert(std::is_invocable_v<ExportFunc>);

    auto importInternal = [importFunc = std::move(importFunc)](std::any data) -> QXmppTask<Result<>> {
        Q_ASSERT(std::type_index(data.type()) == std::type_index(typeid(DataType)));
        return importFunc(std::any_cast<DataType>(std::move(data)));
    };

    using AnyResult = std::variant<std::any, QXmppError>;
    auto exportInternal = [this, exportFunc = std::move(exportFunc)]() -> QXmppTask<AnyResult> {
        co_return std::visit(
            overloaded {
                [](DataType data) -> AnyResult { return std::any(std::move(data)); },
                [](QXmppError err) -> AnyResult { return err; },
            },
            co_await exportFunc());
    };

    registerMigrationDataInternal(std::type_index(typeid(DataType)), std::move(importInternal), std::move(exportInternal));
}

template<typename DataType>
void QXmppAccountMigrationManager::unregisterExportData()
{
    unregisterMigrationDataInternal(std::type_index(typeid(DataType)));
}
#endif

#endif

// SPDX-FileCopyrightText: 2025 Linus Jahn <lnj@kaidan.im>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#ifndef QXMPPMUCFORMS_H
#define QXMPPMUCFORMS_H

#include "QXmppDataFormBase.h"
#include "QXmppJid.h"

namespace QXmpp::Private {
struct MucRoomConfigPrivate;
struct MucRoomInfoPrivate;
struct MucVoiceRequestPrivate;
}  // namespace QXmpp::Private

namespace QXmpp {
class MucManager;
}

namespace QXmpp::Muc {

class QXMPP_EXPORT RoomInfo : public QXmppExtensibleDataFormBase
{
public:
    /*! FORM_TYPE of this data form */
    static constexpr QStringView DataFormType = QXmpp::Private::ns_muc_roominfo;
    static std::optional<RoomInfo> fromDataForm(const QXmppDataForm &);

    RoomInfo();
    QXMPP_PRIVATE_DECLARE_RULE_OF_SIX(RoomInfo)

    std::optional<bool> subjectChangeable() const;
    void setSubjectChangeable(std::optional<bool> newSubjectChangeable);

    QString subject() const;
    void setSubject(const QString &newSubject);

    std::optional<quint32> occupants() const;
    void setOccupants(std::optional<quint32> newOccupants);

    QString language() const;
    void setLanguage(const QString &newLanguage);

    QString description() const;
    void setDescription(const QString &newDescription);

    QList<QXmpp::Jid> contactJids() const;
    void setContactJids(const QList<QXmpp::Jid> &newContactJids);

    std::optional<quint32> maxHistoryFetch() const;
    void setMaxHistoryFetch(std::optional<quint32> newMaxHistoryFetch);

    QStringList avatarHashes() const;
    void setAvatarHashes(const QStringList &hashes);

    std::optional<double> messageActivity() const;
    void setMessageActivity(std::optional<double> messagesPerHour);

    std::optional<bool> canMembersInvite() const;
    void setCanMembersInvite(std::optional<bool> value);

    bool operator==(const RoomInfo &other) const;

protected:
    QString formType() const override;
    bool parseField(const QXmppDataForm::Field &) override;
    void serializeForm(QXmppDataForm &) const override;

private:
    QSharedDataPointer<Private::MucRoomInfoPrivate> d;
};

class QXMPP_EXPORT VoiceRequest : public QXmppExtensibleDataFormBase
{
public:
    /*! FORM_TYPE of this data form */
    static constexpr QStringView DataFormType = QXmpp::Private::ns_muc_request;
    static std::optional<VoiceRequest> fromDataForm(const QXmppDataForm &);

    VoiceRequest();
    QXMPP_PRIVATE_DECLARE_RULE_OF_SIX(VoiceRequest)

    std::optional<QXmpp::Jid> jid() const;
    void setJid(const std::optional<QXmpp::Jid> &jid);

    QString nick() const;
    void setNick(const QString &nick);

    std::optional<bool> requestAllow() const;
    void setRequestAllow(std::optional<bool> allow);

    QXmppDataForm toDataForm() const override;

protected:
    QString formType() const override;
    bool parseField(const QXmppDataForm::Field &) override;
    void serializeForm(QXmppDataForm &) const override;

private:
    QSharedDataPointer<Private::MucVoiceRequestPrivate> d;
};

class QXMPP_EXPORT RoomConfig : public QXmppExtensibleDataFormBase
{
public:
    /*!
        \enum QXmpp::Muc::RoomConfig::AllowPrivateMessages

        Controls who may send private messages inside the room (\c muc#roomconfig_allowpm).

        \value Anyone Anyone in the room may send private messages.
        \value Participants Only participants (with voice) may send private messages.
        \value Moderators Only moderators may send private messages.
        \value Nobody Private messages are disabled.
    */
    enum class AllowPrivateMessages {
        Anyone,
        Participants,
        Moderators,
        Nobody,
    };

    /*!
        \enum QXmpp::Muc::RoomConfig::WhoCanDiscoverJids

        Controls which occupants can discover the real JIDs of other occupants
        (\c muc#roomconfig_whois).

        \value Moderators Only moderators can discover real JIDs (semi-anonymous room).
        \value Anyone All occupants can see real JIDs (non-anonymous room).
    */
    enum class WhoCanDiscoverJids {
        Moderators,
        Anyone,
    };

    /*! FORM_TYPE of this data form */
    static constexpr QStringView DataFormType = QXmpp::Private::ns_muc_roomconfig;
    static std::optional<RoomConfig> fromDataForm(const QXmppDataForm &);

    RoomConfig();
    QXMPP_PRIVATE_DECLARE_RULE_OF_SIX(RoomConfig)

    std::optional<QString> name() const;
    void setName(const std::optional<QString> &name);

    std::optional<QString> description() const;
    void setDescription(const std::optional<QString> &description);

    std::optional<QString> language() const;
    void setLanguage(const std::optional<QString> &language);

    std::optional<bool> isPublic() const;
    void setPublic(std::optional<bool> value);

    std::optional<bool> isPersistent() const;
    void setPersistent(std::optional<bool> value);

    std::optional<bool> isMembersOnly() const;
    void setMembersOnly(std::optional<bool> value);

    std::optional<bool> isModerated() const;
    void setModerated(std::optional<bool> value);

    std::optional<bool> isPasswordProtected() const;
    void setPasswordProtected(std::optional<bool> value);

    std::optional<QString> password() const;
    void setPassword(const std::optional<QString> &password);

    std::optional<WhoCanDiscoverJids> whoCanDiscoverJids() const;
    void setWhoCanDiscoverJids(std::optional<WhoCanDiscoverJids> value);

    std::optional<bool> canOccupantsChangeSubject() const;
    void setCanOccupantsChangeSubject(std::optional<bool> value);

    std::optional<bool> canMembersInvite() const;
    void setCanMembersInvite(std::optional<bool> value);

    std::optional<AllowPrivateMessages> allowPrivateMessages() const;
    void setAllowPrivateMessages(std::optional<AllowPrivateMessages> value);

    std::optional<bool> enableLogging() const;
    void setEnableLogging(std::optional<bool> value);

    std::optional<bool> enableArchiving() const;
    void setEnableArchiving(std::optional<bool> value);

    std::optional<int> maxUsers() const;
    void setMaxUsers(std::optional<int> value);

    std::optional<QList<QXmpp::Jid>> owners() const;
    void setOwners(const std::optional<QList<QXmpp::Jid>> &owners);

    std::optional<QList<QXmpp::Jid>> admins() const;
    void setAdmins(const std::optional<QList<QXmpp::Jid>> &admins);

protected:
    QString formType() const override;
    bool parseField(const QXmppDataForm::Field &) override;
    void serializeForm(QXmppDataForm &) const override;

private:
    bool hasOfferedFields() const;
    void setOfferedFields(const RoomConfig &serviceConfig);
    QStringList unsupportedFields(const RoomConfig &serviceConfig) const;

    friend class Room;
    friend class QXmpp::MucManager;
    QSharedDataPointer<Private::MucRoomConfigPrivate> d;
};

}  // namespace QXmpp::Muc

#if QXMPP_DEPRECATED_SINCE(1, 18)
using QXmppMucRoomInfo [[deprecated("Use QXmpp::Muc::RoomInfo")]] = QXmpp::Muc::RoomInfo;
using QXmppMucRoomConfig [[deprecated("Use QXmpp::Muc::RoomConfig")]] = QXmpp::Muc::RoomConfig;
using QXmppMucVoiceRequest [[deprecated("Use QXmpp::Muc::VoiceRequest")]] = QXmpp::Muc::VoiceRequest;
#endif

#endif  // QXMPPMUCFORMS_H

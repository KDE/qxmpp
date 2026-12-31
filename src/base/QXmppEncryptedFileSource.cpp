// SPDX-FileCopyrightText: 2022 Linus Jahn <lnj@kaidan.im>
// SPDX-FileCopyrightText: 2022 Jonah Brüchert <jbb@kaidan.im>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#include "QXmppEncryptedFileSource.h"

#include "QXmppConstants_p.h"
#include "QXmppHttpFileSource.h"
#include "QXmppUtils_p.h"

#include "Enums.h"
#include "StringLiterals.h"
#include "XmlWriter.h"

#include <optional>

#include <QDomElement>
#include <QXmlStreamWriter>

using namespace QXmpp;
using namespace QXmpp::Private;

template<>
struct Enums::Data<Cipher> {
    static constexpr auto Values = makeValues<Cipher>({
        { Aes128GcmNoPad, u"urn:xmpp:ciphers:aes-128-gcm-nopadding:0" },
        { Aes256GcmNoPad, u"urn:xmpp:ciphers:aes-256-gcm-nopadding:0" },
        { Aes256CbcPkcs7, u"urn:xmpp:ciphers:aes-256-cbc-pkcs7:0" },
    });
};

class QXmppEncryptedFileSourcePrivate : public QSharedData
{
public:
    Cipher cipher = Aes128GcmNoPad;
    QByteArray key;
    QByteArray iv;
    QList<QXmppHash> hashes;
    QList<QXmppHttpFileSource> httpSources;
};

QXMPP_PRIVATE_DEFINE_RULE_OF_SIX(QXmppEncryptedFileSource)

/*!
    \class QXmppEncryptedFileSource
    \inmodule QXmpp
    \inheaderfile QXmppEncryptedFileSource.h

    \brief Represents an encrypted file source for file sharing.

    \since QXmpp 1.5
*/

QXmppEncryptedFileSource::QXmppEncryptedFileSource()
    : d(new QXmppEncryptedFileSourcePrivate())
{
}

/*!
    Returns whether \a other contains the same data.

    \since QXmpp 1.18
*/
bool QXmppEncryptedFileSource::operator==(const QXmppEncryptedFileSource &other) const
{
    return d == other.d ||
        (d->cipher == other.d->cipher &&
         d->key == other.d->key &&
         d->iv == other.d->iv &&
         d->hashes == other.d->hashes &&
         d->httpSources == other.d->httpSources);
}

/*! Returns the cipher that was used to encrypt the data in this file source */
Cipher QXmppEncryptedFileSource::cipher() const
{
    return d->cipher;
}

/*!
    Sets the cipher that was used to encrypt the data in this file source

    \a newCipher.
*/
void QXmppEncryptedFileSource::setCipher(Cipher newCipher)
{
    d->cipher = newCipher;
}

/*! Returns the key that can be used to decrypt the data in this file source */
const QByteArray &QXmppEncryptedFileSource::key() const
{
    return d->key;
}

/*!
    Sets the key that was used to encrypt the data in this file source

    \a newKey.
*/
void QXmppEncryptedFileSource::setKey(const QByteArray &newKey)
{
    d->key = newKey;
}

/*! Returns the Initialization vector that can be used to decrypt the data in this file source */
const QByteArray &QXmppEncryptedFileSource::iv() const
{
    return d->iv;
}

/*!
    Sets the initialization vector that was used to encrypt the data in this file source

    \a newIv.
*/
void QXmppEncryptedFileSource::setIv(const QByteArray &newIv)
{
    d->iv = newIv;
}

/*! Returns the hashes of the file contained in this file source */
const QList<QXmppHash> &QXmppEncryptedFileSource::hashes() const
{
    return d->hashes;
}

/*!
    Sets the hashes of the file contained in this file source

    \a newHashes.
*/
void QXmppEncryptedFileSource::setHashes(const QList<QXmppHash> &newHashes)
{
    d->hashes = newHashes;
}

/*! Returns the http sources that can be used to retrieve the encrypted data */
const QList<QXmppHttpFileSource> &QXmppEncryptedFileSource::httpSources() const
{
    return d->httpSources;
}

/*!
    Sets the http sources containing the encrypted data

    \a newHttpSources.
*/
void QXmppEncryptedFileSource::setHttpSources(const QList<QXmppHttpFileSource> &newHttpSources)
{
    d->httpSources = newHttpSources;
}

// Whether the key and IV can be used with the cipher. QXmpp up to 1.17 sent 32 bytes as the IV of
// AES-CBC, of which only the first 16 are used.
static bool hasValidKeyAndIv(Cipher cipher, const QByteArray &key, const QByteArray &iv)
{
    switch (cipher) {
    case Aes128GcmNoPad:
        return key.size() == 16 && !iv.isEmpty();
    case Aes256GcmNoPad:
        return key.size() == 32 && !iv.isEmpty();
    case Aes256CbcPkcs7:
        return key.size() == 32 && iv.size() >= 16;
    }
    return false;
}

bool QXmppEncryptedFileSource::parse(const QDomElement &el)
{
    if (auto parsedCipher = Enums::fromString<Cipher>(el.attribute(u"cipher"_s))) {
        d->cipher = *parsedCipher;
    } else {
        return false;
    }

    auto keyEl = el.firstChildElement(u"key"_s);
    if (keyEl.isNull()) {
        return false;
    }
    if (auto data = parseBase64(keyEl.text())) {
        d->key = std::move(*data);
    } else {
        return false;
    }

    auto ivEl = el.firstChildElement(u"iv"_s);
    if (ivEl.isNull()) {
        return false;
    }
    if (auto data = parseBase64(ivEl.text())) {
        d->iv = std::move(*data);
    } else {
        return false;
    }
    if (!hasValidKeyAndIv(d->cipher, d->key, d->iv)) {
        return false;
    }
    d->hashes = parseChildElements<QList<QXmppHash>>(el);

    auto sourcesEl = el.firstChildElement(u"sources"_s);
    if (sourcesEl.isNull()) {
        return false;
    }
    d->httpSources = parseChildElements<QList<QXmppHttpFileSource>>(sourcesEl);

    return true;
}

void QXmppEncryptedFileSource::toXml(QXmlStreamWriter *writer) const
{
    XmlWriter(writer).write(Element {
        XmlTag,
        Attribute { u"cipher", d->cipher },
        TextElement { u"key"_s, Base64 { d->key } },
        TextElement { u"iv"_s, Base64 { d->iv } },
        d->hashes,
        Element {
            { u"sources", ns_sfs },
            d->httpSources,
        },
    });
}

/*
 * SPDX-License-Identifier: LGPL-3.0-or-later
 * Copyright (c) 2026 Cryptnox SA
 */

/**
 * @file CryptnoxWallet.cpp
 * @brief Implementation of the high-level CryptnoxWallet API.
 *
 * Coordinates the secure channel layer (@ref CW_SecureChannel) with the
 * higher-level wallet operations declared in @ref CryptnoxWallet.h. Handles
 * connection retries, sensitive buffer wiping on every exit path, PIN/sign
 * payload assembly, and DER signature parsing.
 */

/* NOTE: Do NOT include <Arduino.h> here — this is a platform-independent file.
 * Arduino compatibility shims (F(), HEX, delay) are provided via
 * platform_compat.h which is pulled in transitively through CryptnoxWallet.h. */
#include "CryptnoxWallet.h"
#include "CW_Utils.h"

/* True for the Ed25519 key types (high nibble 0x2 = ed25519 curve). */
static bool cwIsEd25519(uint8_t keyType) {
    return (keyType & 0xF0U) == 0x20U;
}

/* True when every PIN byte is an ASCII digit. */
static bool cwPinIsDigits(const uint8_t* pin, uint8_t pinLength) {
    bool digits = (pin != NULL);
    if (digits) {
        for (uint8_t i = 0U; i < pinLength; i++) {
            if ((pin[i] < static_cast<uint8_t>('0')) ||
                (pin[i] > static_cast<uint8_t>('9'))) {
                digits = false;
            }
        }
    }
    return digits;
}

/* PIN length: bytes up to the first 0x00, at most CW_MAX_PIN_LENGTH. */
static uint8_t cwPinLength(const CW_SignRequest& request) {
    uint8_t pinLength = 0U;
    while ((pinLength < CW_MAX_PIN_LENGTH) && (request.pin[pinLength] != 0U)) {
        pinLength++;
    }
    return pinLength;
}

/* True when every byte is printable ASCII (0x20..0x7E). */
static bool cwIsPrintable(const uint8_t* text, uint8_t len) {
    bool ok = true;
    for (uint8_t i = 0U; i < len; i++) {
        if ((text[i] < 0x20U) || (text[i] > 0x7EU)) { ok = false; }
    }
    return ok;
}

/* True when the SIGN key type carries a BIP32 derivation path
 * (low nibble 1 = derive, 2 = derive-and-make-current). */
static bool cwSignNeedsPath(uint8_t keyType) {
    uint8_t derivation = keyType & 0x0FU;
    return (derivation == 1U) || (derivation == 2U);
}

/* SIGN key types: current / derive on k1, r1, ed25519, plus PIN-less k1.
 * Derive-and-make-current (low nibble 2) changes the card's current key as a
 * side effect, and unknown values would go straight into P1: refused. */
static bool cwSignKeyTypeAllowed(uint8_t keyType) {
    return (keyType == CW_SIGN_CURR_K1)      || (keyType == CW_SIGN_DERIVE_K1) ||
           (keyType == CW_SIGN_CURR_R1)      || (keyType == CW_SIGN_DERIVE_R1) ||
           (keyType == CW_SIGN_PINLESS_K1)   ||
           (keyType == CW_SIGN_CURR_ED25519) || (keyType == CW_SIGN_DERIVE_ED25519);
}

/* Read one DER INTEGER at der[pos] (tag, short-form length, value), refusing
 * a missing tag or length byte, a zero-length or over-long INTEGER, a 33-byte
 * one without the 0x00 pad, a negative or non-minimal one (sign bit set, or a
 * superfluous leading 0x00), and the value 0 (M4). */
static bool cwDerReadInt(const uint8_t* der, uint8_t derLength, uint8_t& pos,
                         uint8_t* out, uint8_t& outLength) {
    bool ok = false;

    if (((pos + 1U) < derLength) && (der[pos] == CW_DER_TAG_INTEGER)) {
        const uint8_t len = der[pos + 1U];
        const uint8_t* p = der + pos + 2U;

        if ((len >= 1U) && (len <= 33U) && (((uint16_t)pos + 2U + len) <= derLength) &&
            ((len < 33U) || (p[0] == 0x00U)) &&
            ((p[0] & 0x80U) == 0U) &&
            ((len == 1U) || (p[0] != 0x00U) || ((p[1] & 0x80U) != 0U))) {
            uint8_t acc = 0U;
            for (uint8_t i = 0U; i < len; i++) { acc |= p[i]; }
            if (acc != 0U) {
                (void)CW_Utils::safe_memcpy(out, 33U, p, len);
                outLength = len;
                pos = (uint8_t)(pos + 2U + len);
                ok = true;
            }
        }
    }

    return ok;
}

/* GET PUBLIC KEY is a read: only current / derive on k1, r1, ed25519.
 * Excluded:
 *  - derive-and-make-current (low nibble 2): would change the card's current key;
 *  - PIN-less path (low nibble 3, CW_SIGN_PINLESS_K1): a SIGN-only mode, not a key to read. */
static bool cwPubKeyTypeAllowed(uint8_t keyType) {
    return (keyType == CW_SIGN_CURR_K1)      || (keyType == CW_SIGN_DERIVE_K1) ||
           (keyType == CW_SIGN_CURR_R1)      || (keyType == CW_SIGN_DERIVE_R1) ||
           (keyType == CW_SIGN_CURR_ED25519) || (keyType == CW_SIGN_DERIVE_ED25519);
}

/* Largest Ed25519 message that still fits one secure-channel page for THIS
 * request. buildSignPayload() lays the data field out as
 * [len(2)|msg|path?|pin(9)], so the room left for the message depends on the
 * path the request actually carries.
 *
 * CW_MAX_ED25519_MESSAGE_LENGTH assumes the worst case,
 * CW_MAX_DERIVE_PATH_LENGTH (20), and so rejects messages that do fit: a 4-level
 * Solana path is 16 bytes, which leaves room for 181 rather than 177. That
 * difference is what decides whether a ~180-byte SPL transfer can be signed with
 * the path inside the SIGN command (P1 0x21) instead of requiring the key to be
 * made current beforehand.
 *
 * The card itself is not the limit here: the v2.0 SIGN spec allows up to 1200
 * bytes of raw data for P1 0x20/0x21. The 208-byte ceiling is this SDK's
 * single-page secure-channel buffer. */
static uint16_t cwMaxEd25519Message(const CW_SignRequest& request) {
    /* Callers must have rejected an over-long path first (validateSignRequest
     * does), otherwise the subtraction below would wrap. */
    uint16_t overhead = 2U;  /* big-endian message length prefix */

    if (cwSignNeedsPath(request.keyType) && (request.derivePath != NULL)) {
        overhead = (uint16_t)(overhead + request.derivePathLength);
    }
    if (!request.pinLessMode) {
        overhead = (uint16_t)(overhead + CW_MAX_PIN_LENGTH);
    }

    return (uint16_t)(CW_USER_DATA_PAGE_SIZE - overhead);
}

/******************************************************************
 * Constructor
 ******************************************************************/

// cppcheck-suppress misra-c2012-12.3 -- C++: member initializer-list commas are not the comma operator
CryptnoxWallet::CryptnoxWallet(CW_NfcTransport& driver, CW_Logger& logger,
                               CW_CryptoProvider& crypto, CW_Platform& platform)
    : _logger(logger), _platform(platform), _secure(driver, logger, crypto, platform) {
}

/******************************************************************
 * Public methods
 ******************************************************************/

bool CryptnoxWallet::begin() {
    bool ret = _secure.begin();
    if (ret) {
        printPN532FirmwareVersion();
    }
    return ret;
}

bool CryptnoxWallet::connect(CW_SecureSession& session) {
    bool ret = false;
    session.clear(); /* CRIT-04: clear any stale keys from a previous or partial session */

    for (uint8_t attempt = 0U; (attempt < CW_CONNECT_MAX_ATTEMPTS) && (ret == false); attempt++) {
        if (attempt > 0U) {
            session.clear(); /* CRIT-04: clear partial keys left by a failed attempt before retrying */
#if CW_DEBUG_LOGGING
            _logger.print(F("Retrying card connection (attempt "));
            _logger.print((uint8_t)(attempt + 1U));
            _logger.println(F(")..."));
#endif
            _secure.resetReader();
            _platform.sleep_ms(200U);
        }

        if (_secure.inListPassiveTarget()) {
            _platform.sleep_ms(200U);
            if (establishSecureChannel(session)) {
                ret = true;
            }
        }
    }

    if (!ret) {
        session.clear(); /* CRIT-04: clear any partial keys from the final failed attempt */
    }

    return ret;
}

bool CryptnoxWallet::establishSecureChannel(CW_SecureSession& session) {
    bool ret = false;

    /* Declare all sensitive stack buffers at function entry so they can be
     * wiped on every exit path (H-01, M-02). */
    uint8_t cardCertificate[146U]      = { 0U };
    uint8_t cardCertificateLength      = 0U;
    uint8_t cardEphemeralPubKey[64U]   = { 0U };
    uint8_t openSecureChannelSalt[32U] = { 0U };
    uint8_t clientPrivateKey[32U]      = { 0U };
    uint8_t clientPublicKey[64U]       = { 0U };
    CW_Curve sessionCurve              = CW_CURVE_SECP256R1;

    _lastCertResult = CW_CERT_OK;   /* only a failed chain check sets it */

    if (_secure.selectApdu()) {
        /* Fetch the manufacturer certificate BEFORE getCardCertificate().
         * The Cryptnox card state machine advances after GET_CARD_CERTIFICATE
         * (INS=F8) and will not respond to GET_MANUFACTURER_CERTIFICATE (INS=F7)
         * after that point.  Pre-fetching here caches the cert inside
         * CW_SecureChannel so that verifyCertificateChain() can use it without
         * issuing another APDU. */
        if (!_secure.preFetchManufacturerCert()) {
#if CW_DEBUG_LOGGING
            _logger.println(F("Failed to pre-fetch manufacturer certificate"));
#endif
        } else {
            if (_secure.getCardCertificate(cardCertificate, cardCertificateLength)) {
#if CW_VERIFY_CERT
                uint8_t certResult = _secure.verifyCertificateChain(cardCertificate,
                                                                    cardCertificateLength);
#else
                /* CW_VERIFY_CERT=0: the chain is not checked at all, so any card
                 * is accepted and will sign whatever it is given. Logged outside
                 * CW_DEBUG_LOGGING so the build can never do this silently. */
                uint8_t certResult = CW_CERT_OK;
                _logger.println(F("*** CW_VERIFY_CERT=0: card authenticity NOT verified."));
#endif
                if (certResult != CW_CERT_OK) {
                    _lastCertResult = certResult;   /* for lastCertResult() */
#if CW_DEBUG_LOGGING
                    _logger.print(F("Card authenticity check failed (code 0x"));
                    _logger.print(certResult, HEX);
                    _logger.println(F("). Aborting."));
#endif
                } else {
                    if (_secure.extractCardEphemeralKey(cardCertificate,
                                                        cardCertificateLength,
                                                        cardEphemeralPubKey)) {
                        if (_secure.openSecureChannel(openSecureChannelSalt, clientPublicKey,
                                                      clientPrivateKey, sessionCurve)) {
                            if (_secure.mutuallyAuthenticate(session, openSecureChannelSalt,
                                                            clientPublicKey, clientPrivateKey,
                                                            sessionCurve, cardEphemeralPubKey)) {
#if CW_DEBUG_LOGGING
                                _logger.println(F("Secure channel established"));
#endif
                                ret = true;
                            } else {
#if CW_DEBUG_LOGGING
                                _logger.println(F("Mutual authentication failed"));
#endif
                            }
                        } else {
#if CW_DEBUG_LOGGING
                            _logger.println(F("Failed to open secure channel"));
#endif
                        }
                    } else {
#if CW_DEBUG_LOGGING
                        _logger.println(F("Failed to extract card ephemeral key"));
#endif
                    }
                }
            } else {
#if CW_DEBUG_LOGGING
                _logger.println(F("Failed to get card certificate"));
#endif
            }
        } /* end preFetchManufacturerCert else */
    } else {
#if CW_DEBUG_LOGGING
        _logger.println(F("Failed to select Cryptnox application"));
#endif
    }

    /* Wipe all sensitive ephemeral key material on every exit path (H-01, M-02). */
    CW_Utils::secure_wipe(clientPrivateKey,      sizeof(clientPrivateKey));
    CW_Utils::secure_wipe(openSecureChannelSalt, sizeof(openSecureChannelSalt));
    CW_Utils::secure_wipe(clientPublicKey,       sizeof(clientPublicKey));
    CW_Utils::secure_wipe(cardEphemeralPubKey,   sizeof(cardEphemeralPubKey));
    CW_Utils::secure_wipe(cardCertificate,       sizeof(cardCertificate));

    return ret;
}

void CryptnoxWallet::disconnect(CW_SecureSession& session) {
    session.clear();  /* unconditionally: a half-cleared session still holds Kmac / IV */
    _secure.resetReader();
}

bool CryptnoxWallet::getCardInfo(CW_SecureSession& session, CW_CardInfo* info) {
    bool ret = false;
    if (!isSecureChannelOpen(session)) {
#if CW_DEBUG_LOGGING
        _logger.println(F("Error: Secure channel not open. Cannot get card info."));
#endif
        return false;
    }
    uint8_t data[] = { 0x00U };
    uint8_t apdu[] = { 0x80U, 0xFAU, 0x00U, 0x00U };

    uint8_t  decrypted[CW_SECURE_PAYLOAD_MAX] = { 0U };
    uint16_t decryptedLen    = 0U;

    ret = _secure.aesCbcEncrypt(session, apdu, sizeof(apdu),
                                data, sizeof(data),
                                decrypted, sizeof(decrypted), &decryptedLen);

    if (ret && (info != NULL)) {
        /* Response layout (Cryptnox basic_g1 spec):
         *   [byte0] [name_len(1)] [name(name_len)]
         *           [email_len(1)] [email(email_len)] [... more fields ...]
         * byte0 = unused/flags. */
        ret = false;
        if (decryptedLen >= 4U) {
            uint16_t pos     = 1U;
            uint8_t  nameLen = decrypted[pos];
            pos += 1U;
            if ((nameLen <= CW_CARD_NAME_MAX_LEN) &&
                ((uint16_t)(pos + nameLen + 1U) <= decryptedLen) &&
                cwIsPrintable(decrypted + pos, nameLen)) {
                /* Parse into a scratch copy: *info is written only when both fields
                 * are valid printable ASCII (they may be shown on a display). */
                CW_CardInfo parsed{};
                (void)CW_Utils::safe_memcpy(reinterpret_cast<uint8_t*>(parsed.name),
                                            sizeof(parsed.name),
                                            decrypted + pos, nameLen);
                pos += nameLen;

                uint8_t emailLen = decrypted[pos];
                pos += 1U;
                if ((emailLen <= CW_CARD_EMAIL_MAX_LEN) &&
                    ((uint16_t)(pos + emailLen) <= decryptedLen) &&
                    cwIsPrintable(decrypted + pos, emailLen)) {
                    (void)CW_Utils::safe_memcpy(reinterpret_cast<uint8_t*>(parsed.email),
                                                sizeof(parsed.email),
                                                decrypted + pos, emailLen);
                    *info = parsed;
                    ret = true;
                }
            }
        }
    }

    CW_Utils::secure_wipe(decrypted, sizeof(decrypted));
    return ret;
}

bool CryptnoxWallet::verifyPin(CW_SecureSession& session, const uint8_t* pin, uint8_t pinLength) {
    bool ret = false;
    if (!isSecureChannelOpen(session)) {
#if CW_DEBUG_LOGGING
        _logger.println(F("Error: Secure channel not open. Cannot verify PIN."));
#endif
    }
    else if ((pin == NULL) || (pinLength < CW_MIN_PIN_LENGTH) ||
             (pinLength > CW_MAX_PIN_LENGTH) || !cwPinIsDigits(pin, pinLength)) {
#if CW_DEBUG_LOGGING
        _logger.println(F("Error: Invalid PIN (must be 4-9 digits)."));
#endif
    }
    else {
        uint8_t paddedPin[CW_MAX_PIN_LENGTH] = { 0U };
        (void)CW_Utils::safe_memcpy(paddedPin, sizeof(paddedPin), pin, pinLength);
        uint8_t apdu[] = { 0x80U, 0x20U, 0x00U, 0x00U };
        ret = _secure.aesCbcEncrypt(session, apdu, sizeof(apdu), paddedPin, CW_MAX_PIN_LENGTH);
        CW_Utils::secure_wipe(paddedPin, sizeof(paddedPin));
    }
    return ret;
}


bool CryptnoxWallet::writeUserData(CW_SecureSession& session,
                                    const uint8_t* data, uint16_t dataLength) {
    bool ret = false;

    if (!isSecureChannelOpen(session)) {
#if CW_DEBUG_LOGGING
        _logger.println(F("Error: Secure channel not open. Cannot write user data."));
#endif
    }
    else if ((data == NULL) || (dataLength == 0U)) {
#if CW_DEBUG_LOGGING
        _logger.println(F("Error: Invalid data for write user data."));
#endif
    }
    else if (dataLength > CW_USER_DATA_PAGE_SIZE) {
        /* The applet's WRITE (0xFC) P2 selects a 1200-byte logical page written
         * at offset 1200*P2, not a chunk counter — so multiple single-APDU
         * chunks cannot be concatenated over this transport. Reject anything
         * that won't fit one page instead of silently corrupting the write. */
#if CW_DEBUG_LOGGING
        _logger.print(F("Error: user data exceeds one page ("));
        _logger.print((uint8_t)CW_USER_DATA_PAGE_SIZE);
        _logger.println(F(" B max for this transport)."));
#endif
    }
    else {
        /* P1 = 0 (write user data slot; P1 is the applet's operation selector,
         * not a slot index), P2 = 0 (logical page 0). */
        uint8_t apdu[] = { 0x80U, 0xFCU, 0x00U, 0x00U };
        ret = _secure.aesCbcEncrypt(session, apdu, sizeof(apdu), data, dataLength);
#if CW_DEBUG_LOGGING
        if (!ret) {
            _logger.println(F("Error: Write user data failed."));
        }
#endif
    }

    return ret;
}

bool CryptnoxWallet::getPublicKey(CW_SecureSession& session,
                                  const uint8_t* derivePath,
                                  uint8_t derivePathLength,
                                  uint8_t* publicKey64) {
    bool ret = false;
    /* SEC1 uncompressed point: 0x04 || X || Y. Some applet versions answer
     * with the bare coordinates, so accept both. */
    uint8_t  key[CW_SEC1_PUBKEY_SIZE] = { 0U };
    uint16_t keyLength = 0U;
    const uint8_t keyType = (derivePath != NULL) ? CW_SIGN_DERIVE_K1 : CW_SIGN_CURR_K1;

    if ((publicKey64 == NULL) ||
        ((derivePath == NULL) != (derivePathLength == 0U))) {
#if CW_DEBUG_LOGGING
        _logger.println(F("Error: Invalid arguments for get public key."));
#endif
    }
    else if (getPublicKey(session, keyType, derivePath, derivePathLength,
                          key, sizeof(key), keyLength)) {
        if ((keyLength == CW_SEC1_PUBKEY_SIZE) && (key[0] == CW_SEC1_UNCOMPRESSED_TAG)) {
            ret = CW_Utils::safe_memcpy(publicKey64, CW_RAW_PUBKEY_SIZE, &key[1], CW_RAW_PUBKEY_SIZE);
        }
        else if (keyLength == CW_RAW_PUBKEY_SIZE) {
            ret = CW_Utils::safe_memcpy(publicKey64, CW_RAW_PUBKEY_SIZE, key, CW_RAW_PUBKEY_SIZE);
        }
        else {
#if CW_DEBUG_LOGGING
            _logger.println(F("Get public key: unexpected response length."));
#endif
        }
    }
    else {
        /* getPublicKey() above already logged the cause. */
    }

    CW_Utils::secure_wipe(key, sizeof(key));
    return ret;
}

CW_SignResult CryptnoxWallet::sign(CW_SignRequest& request) {
    CW_SignResult result{};

    if (validateSignRequest(request, result)) {
        /* One secure-channel page holds the largest framed payload for either
         * scheme: ECDSA [hash|path|pin] or Ed25519 [len(2)|msg|path|pin]. */
        uint8_t data[CW_USER_DATA_PAGE_SIZE] = { 0U };
        uint16_t dataLength = 0U;

        buildSignPayload(request, data, dataLength);

        uint8_t derResponse[CW_SECURE_PAYLOAD_MAX] = { 0U };
        uint16_t derLength = 0U;

        if (sendSignApdu(request, data, dataLength, derResponse, sizeof(derResponse),
                         derLength, result)) {
            /* Ed25519 (EdDSA) and Schnorr BIP340 both return a raw 64-byte
             * R||S signature with no DER wrapper; ECDSA (low-S / EOSIO) returns
             * a DER SEQUENCE that extractRawSignature() unpacks. */
            const bool rawSig = cwIsEd25519(request.keyType) ||
                                (request.signatureType == CW_SIGN_SIG_SCHNORR_BIP340);
            if (rawSig) {
                if (derLength == CW_RAW_SIGNATURE_SIZE) {
                    (void)CW_Utils::safe_memcpy(result.signature, sizeof(result.signature),
                                                derResponse, CW_RAW_SIGNATURE_SIZE);
                    debugPrintSignature(result.signature);
                    result.errorCode = CW_OK;
                } else {
#if CW_DEBUG_LOGGING
                    _logger.println(F("Error: raw signature not 64 bytes."));
#endif
                    result.errorCode = CW_NOK;
                }
            } else if (extractRawSignature(derResponse, derLength, result)) {
                debugPrintSignature(result.signature);
                result.errorCode = CW_OK;
            }
        }
        CW_Utils::secure_wipe(data, sizeof(data));
        CW_Utils::secure_wipe(derResponse, sizeof(derResponse));
    }

    /* Requests are often kept global in sketches: do not leave the PIN there (L13). */
    CW_Utils::secure_wipe(request.pin, sizeof(request.pin));

    return result;
}

bool CryptnoxWallet::getPublicKey(CW_SecureSession& session, uint8_t keyType,
                                   const uint8_t* derivePath, uint8_t derivePathLength,
                                   uint8_t* pubKey, uint16_t pubKeyBufSize,
                                   uint16_t& pubKeyLength) {
    bool ret = false;
    pubKeyLength = 0U;

    if (!isSecureChannelOpen(session)) {
#if CW_DEBUG_LOGGING
        _logger.println(F("Error: Secure channel not open. Cannot get public key."));
#endif
    }
    else if ((pubKey == NULL) || (pubKeyBufSize == 0U)) {
#if CW_DEBUG_LOGGING
        _logger.println(F("Error: Invalid output buffer for get public key."));
#endif
    }
    else if (!cwPubKeyTypeAllowed(keyType)) {
#if CW_DEBUG_LOGGING
        _logger.println(F("Error: Unsupported key type for get public key."));
#endif
    }
    else if (cwIsEd25519(keyType) && (_secure.appletMajor() < 2U)) {
#if CW_DEBUG_LOGGING
        _logger.println(F("Error: Ed25519 requires applet 2.0+."));
#endif
    }
    else if (cwSignNeedsPath(keyType)
                 ? ((derivePath == NULL) || (derivePathLength == 0U) ||
                    (derivePathLength > CW_MAX_DERIVE_PATH_LENGTH) ||
                    ((derivePathLength % 4U) != 0U))
                 : ((derivePath != NULL) || (derivePathLength != 0U))) {
        /* A path with a current-key type would be silently ignored: wrong account. */
#if CW_DEBUG_LOGGING
        _logger.println(F("Error: Invalid derivation path for get public key."));
#endif
    }
    else {
        /* GET PUBLIC KEY (APDU 0x80C2): P1 = derivation|curve, P2 = 0x01.
         * Data is the BIP32 path for DERIVE key types, empty for current-key. */
        uint8_t apdu[] = { 0x80U, 0xC2U, keyType, 0x01U };
        const uint8_t* data = cwSignNeedsPath(keyType) ? derivePath : NULL;
        uint16_t dataLen = cwSignNeedsPath(keyType) ? derivePathLength : 0U;

        uint8_t  decrypted[CW_SECURE_PAYLOAD_MAX] = { 0U };
        uint16_t decryptedLen    = 0U;

        if (_secure.aesCbcEncrypt(session, apdu, sizeof(apdu), data, dataLen,
                                  decrypted, sizeof(decrypted), &decryptedLen)) {
            /* Ed25519: 32 raw bytes. k1/r1: SEC1 uncompressed, or the bare
             * X || Y some applet versions send. */
            const bool wellFormed = cwIsEd25519(keyType)
                ? (decryptedLen == CW_ED25519_PUBKEY_SIZE)
                : (((decryptedLen == CW_SEC1_PUBKEY_SIZE) && (decrypted[0] == CW_SEC1_UNCOMPRESSED_TAG)) ||
                   (decryptedLen == CW_RAW_PUBKEY_SIZE));
            if (wellFormed && (decryptedLen <= pubKeyBufSize)) {
                (void)CW_Utils::safe_memcpy(pubKey, pubKeyBufSize, decrypted, decryptedLen);
                pubKeyLength = decryptedLen;
                ret = true;
            }
#if CW_DEBUG_LOGGING
            else {
                _logger.println(F("Error: public key buffer too small or malformed response."));
            }
#endif
        }
        CW_Utils::secure_wipe(decrypted, sizeof(decrypted));
    }

    return ret;
}

/******************************************************************
 * Static public methods
 ******************************************************************/

bool CryptnoxWallet::parseDerSignature(const uint8_t* der, uint8_t derLength,
                                        uint8_t* r, uint8_t& rLength,
                                        uint8_t* s, uint8_t& sLength) {
    bool ret = false;

    if ((der != NULL) && (derLength >= 8U) && (r != NULL) && (s != NULL) &&
        (der[0] == CW_DER_TAG_SEQUENCE) &&
        ((der[1] & 0x80U) == 0U) &&
        (der[1] == static_cast<uint8_t>(derLength - 2U))) {
        uint8_t pos = 2U;
        ret = cwDerReadInt(der, derLength, pos, r, rLength) &&
              cwDerReadInt(der, derLength, pos, s, sLength) &&
              (pos == derLength);
    }

    return ret;
}

/******************************************************************
 * Private methods
 ******************************************************************/

bool CryptnoxWallet::isSecureChannelOpen(const CW_SecureSession& session) {
    uint8_t acc = 0U;
    for (uint8_t i = 0U; i < CW_AESKEY_SIZE; i++) {
        acc |= session.aesKey[i];
    }
    return (acc != 0U);
}

bool CryptnoxWallet::printPN532FirmwareVersion() {
    return _secure.printFirmwareVersion();
}

bool CryptnoxWallet::validateSignRequest(const CW_SignRequest& request, CW_SignResult& result) {
    bool ret = false;

    if (!isSecureChannelOpen(request.session)) {
#if CW_DEBUG_LOGGING
        _logger.println(F("Error: Secure channel not open. Cannot sign."));
#endif
        result.errorCode = CW_INVALID_SESSION;
    }
    else if ((request.hash == NULL) || (request.hashLength == 0U)) {
#if CW_DEBUG_LOGGING
        _logger.println(F("Error: Invalid parameters for sign."));
#endif
        result.errorCode = CW_SIGN_KEY_TOO_SHORT;
    }
    else if (!cwSignKeyTypeAllowed(request.keyType) ||
             (!cwIsEd25519(request.keyType) &&
              (request.signatureType > CW_SIGN_SIG_SCHNORR_BIP340))) {
#if CW_DEBUG_LOGGING
        _logger.println(F("Error: Unsupported key or signature type for sign."));
#endif
        result.errorCode = CW_SIGN_UNSUPPORTED_KEY_TYPE;
    }
    else if (cwIsEd25519(request.keyType) && (_secure.appletMajor() < 2U)) {
#if CW_DEBUG_LOGGING
        _logger.println(F("Error: Ed25519 requires applet 2.0+."));
#endif
        result.errorCode = CW_SIGN_UNSUPPORTED_KEY_TYPE;
    }
    /* Validate the path BEFORE sizing the message, which subtracts its length
     * from the page: an out-of-range path would make that subtraction wrap and
     * report a nonsense cap. getPublicKey() already applies these same rules. */
    else if (cwSignNeedsPath(request.keyType)
                 ? ((request.derivePath == NULL) || (request.derivePathLength == 0U) ||
                    (request.derivePathLength > CW_MAX_DERIVE_PATH_LENGTH) ||
                    ((request.derivePathLength % 4U) != 0U))
                 : ((request.derivePath != NULL) || (request.derivePathLength != 0U))) {
        /* A path with a current-key type would be silently ignored: wrong account. */
#if CW_DEBUG_LOGGING
        _logger.println(F("Error: Invalid derivation path for sign."));
#endif
        result.errorCode = CW_SIGN_INVALID_PATH;
    }
    else if (request.hashLength > (cwIsEd25519(request.keyType)
                                       ? cwMaxEd25519Message(request)
                                       : CW_HASH_SIZE)) {
#if CW_DEBUG_LOGGING
        _logger.println(F("Error: Message/hash too large to sign."));
#endif
        result.errorCode = CW_SIGN_MESSAGE_TOO_LONG;
    }
    else if (!cwIsEd25519(request.keyType) && (request.hashLength != CW_HASH_SIZE)) {
        /* ECDSA / Schnorr sign exactly a 32-byte digest. A shorter one would
         * pull the PIN (or the path) into the signed bytes, and the PIN could
         * then be brute-forced offline from the signature (M2). */
#if CW_DEBUG_LOGGING
        _logger.println(F("Error: ECDSA / Schnorr need a 32-byte digest."));
#endif
        result.errorCode = CW_SIGN_BAD_DIGEST_LENGTH;
    }
    else if ((request.pinLessMode) != (request.keyType == CW_SIGN_PINLESS_K1)) {
#if CW_DEBUG_LOGGING
        _logger.println(F("Error: PIN-less mode and CW_SIGN_PINLESS_K1 go together."));
#endif
        result.errorCode = CW_SIGN_KEY_TOO_SHORT_WITH_PINLESS_MODE;
    }
    else {
        ret = true;

        if (!request.pinLessMode) {
            uint8_t pinLength = cwPinLength(request);
            const bool digits = cwPinIsDigits(request.pin, pinLength);
            if (((pinLength > 0U) && (pinLength < CW_MIN_PIN_LENGTH)) || !digits) {
#if CW_DEBUG_LOGGING
                _logger.println(F("Error: PIN must be 4-9 ASCII digits."));
#endif
                result.errorCode = CW_SIGN_PIN_INCORRECT;
                ret = false;
            }
        }
    }

    return ret;
}

void CryptnoxWallet::buildSignPayload(const CW_SignRequest& request,
                                       uint8_t* data, uint16_t& dataLength) {
    const size_t kDataBufSize = static_cast<size_t>(CW_USER_DATA_PAGE_SIZE);
    dataLength = 0U;

    if (cwIsEd25519(request.keyType)) {
        /* EdDSA data field (docs.cryptnox.com v2.0 SIGN command):
         *   [2-byte big-endian message length][raw message][path?][PIN(9B, 0x00-padded)]
         * The card hashes the raw message internally, so the length prefix is
         * what delimits the variable-length message from the trailing fields. */
        data[0] = (uint8_t)((request.hashLength >> 8) & 0xFFU);
        data[1] = (uint8_t)(request.hashLength & 0xFFU);
        dataLength = 2U;
    }

    (void)CW_Utils::safe_memcpy(data + dataLength, kDataBufSize - static_cast<size_t>(dataLength),
                                request.hash, request.hashLength);
    dataLength += request.hashLength;

    if (cwSignNeedsPath(request.keyType) &&
        (request.derivePath != NULL) && (request.derivePathLength > 0U)) {
        (void)CW_Utils::safe_memcpy(data + dataLength, kDataBufSize - static_cast<size_t>(dataLength),
                                    request.derivePath, request.derivePathLength);
        dataLength += request.derivePathLength;
    }

    if (!request.pinLessMode) {
        const uint8_t pinLength = cwPinLength(request);
        /* validateSignRequest() sizes the message so the PIN always fits; the
         * capacity check keeps the memset bounded if that ever changes. */
        if ((pinLength > 0U) &&
            ((kDataBufSize - static_cast<size_t>(dataLength)) >= CW_MAX_PIN_LENGTH)) {
            /* PIN is a fixed 9-byte field, right-padded with 0x00. Copy only the
             * PIN itself: bytes after its terminator may be a stale longer PIN,
             * which the card would reject, burning a retry (M2). */
            memset(data + dataLength, 0, CW_MAX_PIN_LENGTH);
            (void)CW_Utils::safe_memcpy(data + dataLength, kDataBufSize - static_cast<size_t>(dataLength),
                                        request.pin, pinLength);
            dataLength += CW_MAX_PIN_LENGTH;
        }
    }
}

bool CryptnoxWallet::sendSignApdu(CW_SignRequest& request, const uint8_t* data,
                                   uint16_t dataLength, uint8_t* derResponse,
                                   uint16_t derResponseSize,
                                   uint16_t& derLength, CW_SignResult& result) {
    bool ret = false;
    /* Ed25519 forces P2 = EdDSA; the caller-supplied signatureType is ignored. */
    uint8_t p2 = cwIsEd25519(request.keyType) ? CW_SIGN_SIG_EDDSA : request.signatureType;
    uint8_t apdu[] = { 0x80U, 0xC0U, request.keyType, p2 };

#if CW_DEBUG_LOGGING
    _logger.println(F("Sending SIGN APDU..."));
#endif

    ret = _secure.aesCbcEncrypt(request.session, apdu, sizeof(apdu), data, dataLength,
                                derResponse, derResponseSize, &derLength);
    result.cardSw = _secure.lastCardSw();
    if (!ret) {
#if CW_DEBUG_LOGGING
        _logger.println(F("Sign APDU failed."));
#endif
        /* Tell a wrong PIN apart: an app retrying "no key" with the same PIN
         * would lock the card (M5). */
        if ((result.cardSw == 0U) || (result.cardSw == 0x9000U)) {
            result.errorCode = CW_SIGN_CHANNEL_ERROR;
        } else if ((result.cardSw & 0xFFF0U) == 0x63C0U) {
            result.errorCode = CW_SIGN_PIN_REJECTED;
        } else {
            result.errorCode = CW_SIGN_NO_KEY_LOADED;
        }
    }

    return ret;
}

bool CryptnoxWallet::extractRawSignature(const uint8_t* derResponse, uint16_t derLength,
                                          CW_SignResult& result) {
    bool ret = false;

    if ((derLength < 2U) || (derResponse[0] != CW_DER_TAG_SEQUENCE)) {
#if CW_DEBUG_LOGGING
        _logger.println(F("Error: Invalid signature data (missing DER SEQUENCE tag)."));
#endif
        result.errorCode = CW_NOK;
    }
    else {
        uint8_t derContentLength = derResponse[1];
        /* uint16_t: 2 + 254 or 255 would wrap in a uint8_t. */
        const uint16_t derTotalLength = static_cast<uint16_t>(2U + derContentLength);

        /* parseDerSigToRaw() takes a uint8_t length; an ECDSA signature is
         * at most 72 bytes anyway. */
        if ((derTotalLength > derLength) || (derTotalLength > UINT8_MAX)) {
#if CW_DEBUG_LOGGING
            _logger.println(F("Error: DER signature length exceeds response."));
#endif
            result.errorCode = CW_NOK;
        }
        else {
            /* Same strict parser as the certificate chain: zero, empty or
             * over-long r / s are refused, never returned as CW_OK (M4). */
            if (!CW_SecureChannel::parseDerSigToRaw(derResponse, static_cast<uint8_t>(derTotalLength),
                                                    result.signature)) {
#if CW_DEBUG_LOGGING
                _logger.println(F("Error: Failed to parse DER signature."));
#endif
                result.errorCode = CW_NOK;
            }
            else {
                ret = true;
            }
        }
    }

    return ret;
}

void CryptnoxWallet::debugPrintSignature(const uint8_t* signature) {
#if CW_DEBUG_LOGGING
    _logger.print(F("Signature ("));
    _logger.print((uint8_t)CW_RAW_SIGNATURE_SIZE);
    _logger.println(F(" bytes):"));
    for (uint8_t i = 0U; i < CW_RAW_SIGNATURE_SIZE; i++) {
        _logger.print(F("0x"));
        if (signature[i] < 0x10U) { _logger.print(F("0")); }
        _logger.print(signature[i], HEX);
        _logger.print(F(" "));
        if (((i + 1U) % 16U == 0U) && ((i + 1U) != CW_RAW_SIGNATURE_SIZE)) { _logger.println(); }
    }
    _logger.println();
#else
    (void)signature;
#endif
}

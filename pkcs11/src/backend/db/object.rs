use std::{mem::size_of, slice};

use base64ct::{Base64, Encoding};
use config_file::CertificateFormat;
// Copyright 2020-2021 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// Copyright 2023 Nitrokey
// SPDX-License-Identifier: Apache-2.0
use cryptoki_sys::{CK_ULONG, CK_UNAVAILABLE_INFORMATION};
use der::{asn1::OctetString, Decode, DecodePem, Encode};
use log::{debug, error, info, trace, warn};
use nethsm_sdk_rs::models::PublicKey;
use x509_cert::Certificate;

use crate::{
    backend::{
        key::{EcKeyType, KeyType, NetHSMId, Pkcs11Id},
        mechanism::{KeyMechanism, Mechanism},
        Error, Pkcs11Error,
    },
    ck::{
        CkAttributeType, CkCertificateCategory, CkCertificateType, CkKeyType, CkMechanismType,
        CkObjectClass,
    },
};

use super::attr::{self, CkRawAttrTemplate};

/// Object and object attribute handling logic. See the PKCS#11
/// Section 4 on objects for more details on how these attributes
/// are handled. Each object has a unique handle and
/// a well defined class (i.e. private key, certificate etc.) and
/// based on this class a well defined set of valid attributes.
/// Since there is no R/W session support these objects are created
/// from the user provisioned database.

#[derive(Debug, Clone)]
pub enum Attr<'a> {
    Byte(u8),
    Bytes(Vec<u8>),
    ByteSlice(&'a [u8]),
    CkUlong([u8; size_of::<cryptoki_sys::CK_ULONG>()]),
}

impl Attr<'_> {
    const CK_TRUE: Self = Self::Byte(cryptoki_sys::CK_TRUE);
    const CK_FALSE: Self = Self::Byte(cryptoki_sys::CK_FALSE);

    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Byte(v) => slice::from_ref(v),
            Self::Bytes(v) => v,
            Self::ByteSlice(v) => v,
            Self::CkUlong(v) => v,
        }
    }
}

impl From<bool> for Attr<'_> {
    fn from(value: bool) -> Self {
        if value {
            Self::CK_TRUE
        } else {
            Self::CK_FALSE
        }
    }
}

impl From<CK_ULONG> for Attr<'_> {
    fn from(value: CK_ULONG) -> Self {
        #[cfg(target_endian = "little")]
        Self::CkUlong(value.to_le_bytes())
    }
}

impl From<CkCertificateCategory> for Attr<'_> {
    fn from(value: CkCertificateCategory) -> Self {
        CK_ULONG::from(value).into()
    }
}

impl From<CkCertificateType> for Attr<'_> {
    fn from(value: CkCertificateType) -> Self {
        CK_ULONG::from(value).into()
    }
}

impl From<CkKeyType> for Attr<'_> {
    fn from(value: CkKeyType) -> Self {
        CK_ULONG::from(value).into()
    }
}

impl From<CkObjectClass> for Attr<'_> {
    fn from(value: CkObjectClass) -> Self {
        CK_ULONG::from(value).into()
    }
}

impl<'a> From<&'a [u8]> for Attr<'a> {
    fn from(value: &'a [u8]) -> Self {
        Self::ByteSlice(value)
    }
}

impl From<Pkcs11Id<'_>> for Attr<'_> {
    fn from(value: Pkcs11Id<'_>) -> Self {
        Self::Bytes(value.into_bytes())
    }
}

impl From<&[CkMechanismType]> for Attr<'_> {
    fn from(value: &[CkMechanismType]) -> Self {
        #[cfg(target_endian = "little")]
        Self::Bytes(
            value
                .iter()
                .flat_map(|x| CK_ULONG::from(*x).to_le_bytes())
                .collect(),
        )
    }
}

impl PartialEq<Attr<'_>> for Attr<'_> {
    fn eq(&self, other: &Attr<'_>) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum ObjectKind {
    PrivateKey,
    PublicKey,
    SecretKey,
    Certificate,
}

impl From<ObjectKind> for CkObjectClass {
    fn from(value: ObjectKind) -> Self {
        match value {
            ObjectKind::PrivateKey => Self::PrivateKey,
            ObjectKind::PublicKey => Self::PublicKey,
            ObjectKind::SecretKey => Self::SecretKey,
            ObjectKind::Certificate => Self::Certificate,
        }
    }
}

impl TryFrom<CkObjectClass> for ObjectKind {
    type Error = Error;

    fn try_from(class: CkObjectClass) -> Result<Self, Self::Error> {
        Ok(match class {
            CkObjectClass::PrivateKey => Self::PrivateKey,
            CkObjectClass::PublicKey => Self::PublicKey,
            CkObjectClass::SecretKey => Self::SecretKey,
            CkObjectClass::Certificate => Self::Certificate,
            CkObjectClass::Other(value) => {
                warn!("Object class not supported: {value}");
                return Err(Error::ObjectClassNotSupported);
            }
        })
    }
}

#[derive(Debug, Clone)]
struct CertificateData {
    certificate: Vec<u8>,
    subject: Vec<u8>,
    issuer: Vec<u8>,
    serial_number: Vec<u8>,
}

impl CertificateData {
    fn new(cert_der: Vec<u8>, cert: &Certificate) -> Result<Self, Error> {
        let tbs_cert = cert.tbs_certificate();
        let subject = tbs_cert.subject().to_der().map_err(Error::Der)?;
        let issuer = tbs_cert.issuer().to_der().map_err(Error::Der)?;
        let serial_number = tbs_cert.serial_number().to_der().map_err(Error::Der)?;
        Ok(Self {
            certificate: cert_der,
            subject,
            issuer,
            serial_number,
        })
    }

    fn attr(&self, ty: CkAttributeType) -> Option<Attr<'_>> {
        Some(match ty {
            // § 4.6.2 Certificate objects
            // missing: CheckValue, StartDate, EndDate, PublicKeyInfo
            CkAttributeType::CertificateType => CkCertificateType::X509.into(),
            CkAttributeType::Trusted => true.into(),
            CkAttributeType::CertificateCategory => CkCertificateCategory::Unspecified.into(),

            // § 4.6.3 X.509 public key certificate objects
            // missing: Url, HashOfSubjectPublicKey, HashOfIssuerPublicKey, JavaMidpSecurityDomain,
            //          NameHashAlgorithm
            // for Id, see Object::attr
            CkAttributeType::Subject => self.subject.as_slice().into(),
            CkAttributeType::Issuer => self.issuer.as_slice().into(),
            CkAttributeType::SerialNumber => self.serial_number.as_slice().into(),
            CkAttributeType::Value => self.certificate.as_slice().into(),

            // Extra attributes that are not expected by the spec
            CkAttributeType::AlwaysAuthenticate => false.into(),
            CkAttributeType::AlwaysSensitive => false.into(),
            CkAttributeType::Extractable => false.into(),
            CkAttributeType::KeyGenMechanism => CK_UNAVAILABLE_INFORMATION.into(),
            CkAttributeType::Local => true.into(),
            CkAttributeType::NeverExtractable => true.into(),
            CkAttributeType::Sensitive => false.into(),
            CkAttributeType::ValueLen => (self.certificate.len() as CK_ULONG).into(),

            _ => {
                return None;
            }
        })
    }
}

#[derive(Debug, Clone)]
struct PublicKeyData {
    ty: PublicKeyTypeData,
}

impl PublicKeyData {
    fn attr(&self, ty: CkAttributeType) -> Option<Attr<'_>> {
        Some(match ty {
            // § 4.7.2 Key objects
            // missing: StartDate, EndDate, KeyGenMechanisms
            // for Id, see Object::attr
            CkAttributeType::KeyType => self.ty.key_type().into(),
            CkAttributeType::Derive => false.into(),
            CkAttributeType::Local => false.into(),
            CkAttributeType::AllowedMechanisms => Attr::ByteSlice(&[]),

            // § 4.8 Public key objects
            // missing: Subject, WrapTemplate, PublicKeyInfo
            CkAttributeType::Encrypt => false.into(),
            CkAttributeType::Verify => false.into(),
            CkAttributeType::VerifyRecover => false.into(),
            CkAttributeType::Wrap => false.into(),
            CkAttributeType::Trusted => false.into(),

            // Extra attributes that are not expected by the spec
            CkAttributeType::AlwaysAuthenticate => false.into(),
            CkAttributeType::AlwaysSensitive => false.into(),
            CkAttributeType::Decrypt => false.into(),
            CkAttributeType::Extractable => false.into(),
            CkAttributeType::NeverExtractable => false.into(),
            CkAttributeType::Sensitive => false.into(),
            CkAttributeType::Sign => false.into(),
            CkAttributeType::SignRecover => false.into(),
            CkAttributeType::Unwrap => false.into(),
            CkAttributeType::Value => Attr::ByteSlice(&[]),
            CkAttributeType::WrapWithTrusted => false.into(),

            _ => {
                return self.ty.attr(ty);
            }
        })
    }
}

#[derive(Debug, Clone)]
enum PublicKeyTypeData {
    Ec(EcPublicKeyData),
    EcEdwards(EcPublicKeyData),
    Rsa(RsaPublicKeyData),
}

impl PublicKeyTypeData {
    fn key_type(&self) -> CkKeyType {
        match self {
            Self::Ec(_) => CkKeyType::Ec,
            Self::EcEdwards(_) => CkKeyType::EcEdwards,
            Self::Rsa(_) => CkKeyType::Rsa,
        }
    }

    fn attr(&self, ty: CkAttributeType) -> Option<Attr<'_>> {
        match self {
            Self::Ec(data) => data.attr(ty),
            Self::EcEdwards(data) => data.attr(ty),
            Self::Rsa(data) => data.attr(ty),
        }
    }
}

#[derive(Debug, Clone)]
struct EcPublicKeyData {
    ec_params: Vec<u8>,
    ec_point: Vec<u8>,
}

impl EcPublicKeyData {
    fn new(key_data: &PublicKey, key_type: EcKeyType) -> Result<Self, Error> {
        let ec_points = key_data
            .public
            .as_ref()
            .ok_or(Error::KeyField("public".to_string()))?
            .data
            .as_ref()
            .ok_or(Error::KeyField("data".to_string()))?;

        let size = key_type.key_size();

        trace!("EC key data: {ec_points:?}");

        let mut ec_point_bytes = Base64::decode_vec(ec_points)?;

        trace!("EC key data bytes length : {}", ec_point_bytes.len());

        // add padding
        while ec_point_bytes.len() < size / 8 {
            ec_point_bytes.insert(0, 0);
        }

        trace!("EC key data bytes: {ec_point_bytes:?}");

        let encoded_points = OctetString::new(ec_point_bytes).unwrap().to_der().unwrap();

        trace!("EC key data encoded len : {}", encoded_points.len());

        let key_params = key_type.to_asn1();
        let ec_params = key_params.to_der().map_err(Error::Der)?;

        Ok(Self {
            ec_params,
            ec_point: encoded_points,
        })
    }

    fn attr(&self, ty: CkAttributeType) -> Option<Attr<'_>> {
        Some(match ty {
            // § 6.3.3 Short Weierstrass Elliptic Curve public key objects
            // § 6.3.5 Edwards Elliptic Curve public key objects
            CkAttributeType::EcParams => self.ec_params.as_slice().into(),
            CkAttributeType::EcPoint => self.ec_point.as_slice().into(),

            _ => {
                return None;
            }
        })
    }
}

#[derive(Debug, Clone)]
struct RsaPublicKeyData {
    modulus: Vec<u8>,
    modulus_bits: CK_ULONG,
    public_exponent: Vec<u8>,
}

impl RsaPublicKeyData {
    fn new(key_data: &PublicKey) -> Result<Self, Error> {
        let key_data = key_data
            .public
            .as_ref()
            .ok_or(Error::KeyField("public".to_string()))?;

        let modulus = key_data
            .modulus
            .as_ref()
            .ok_or(Error::KeyField("modulus".to_string()))?;
        let public_exponent = key_data
            .public_exponent
            .as_ref()
            .ok_or(Error::KeyField("public_exponent".to_string()))?;
        let modulus = Base64::decode_vec(modulus)?;
        let public_exponent = Base64::decode_vec(public_exponent)?;
        let size = modulus.len();

        Ok(Self {
            modulus,
            modulus_bits: (size * 8) as CK_ULONG,
            public_exponent,
        })
    }

    fn attr(&self, ty: CkAttributeType) -> Option<Attr<'_>> {
        Some(match ty {
            // § 6.1.2 RSA public key objects
            CkAttributeType::Modulus => self.modulus.as_slice().into(),
            CkAttributeType::ModulusBits => self.modulus_bits.into(),
            CkAttributeType::PublicExponent => self.public_exponent.as_slice().into(),

            _ => {
                return None;
            }
        })
    }
}

#[derive(Debug, Clone)]
struct PrivateKeyData {
    ty: PrivateKeyTypeData,
    allowed_mechanisms: Vec<CkMechanismType>,
    decrypt: bool,
    sign: bool,
}

impl PrivateKeyData {
    fn attr(&self, ty: CkAttributeType) -> Option<Attr<'_>> {
        Some(match ty {
            // § 4.7.2 Key objects
            // missing: StartDate, EndDate, KeyGenMechanisms
            // for Id, see Object::attr
            CkAttributeType::KeyType => self.ty.key_type().into(),
            CkAttributeType::Derive => false.into(),
            CkAttributeType::Local => false.into(),
            CkAttributeType::AllowedMechanisms => self.allowed_mechanisms.as_slice().into(),

            // § 4.9 Private key objects
            // missing: Subject, UnwrapTemplate, PublicKeyInfo, DeriveTemplate
            CkAttributeType::Sensitive => true.into(),
            CkAttributeType::Decrypt => self.decrypt.into(),
            CkAttributeType::Sign => self.sign.into(),
            CkAttributeType::SignRecover => false.into(),
            CkAttributeType::Unwrap => false.into(),
            CkAttributeType::Extractable => false.into(),
            CkAttributeType::AlwaysSensitive => true.into(),
            CkAttributeType::NeverExtractable => true.into(),
            CkAttributeType::WrapWithTrusted => false.into(),
            CkAttributeType::AlwaysAuthenticate => false.into(),

            // Extra attributes that are not expected by the spec
            CkAttributeType::VerifyRecover => false.into(),
            CkAttributeType::Wrap => false.into(),
            CkAttributeType::Trusted => false.into(),

            _ => {
                return self.ty.attr(ty);
            }
        })
    }
}

#[derive(Debug, Clone)]
enum PrivateKeyTypeData {
    Ec(EcPrivateKeyData),
    EcEdwards(EcPrivateKeyData),
    Rsa(RsaPrivateKeyData),
}

impl PrivateKeyTypeData {
    fn key_type(&self) -> CkKeyType {
        match self {
            Self::Ec(_) => CkKeyType::Ec,
            Self::EcEdwards(_) => CkKeyType::EcEdwards,
            Self::Rsa(_) => CkKeyType::Rsa,
        }
    }

    fn attr(&self, ty: CkAttributeType) -> Option<Attr<'_>> {
        match self {
            Self::Ec(data) => data.attr(ty),
            Self::EcEdwards(data) => data.attr(ty),
            Self::Rsa(data) => data.attr(ty),
        }
    }
}

#[derive(Debug, Clone)]
struct EcPrivateKeyData(EcPublicKeyData);

impl EcPrivateKeyData {
    fn attr(&self, ty: CkAttributeType) -> Option<Attr<'_>> {
        Some(match ty {
            // § 6.3.4 Short Weierstrass Elliptic Curve private key objects
            // § 6.3.6 Edwards Elliptic Curve private key objects
            CkAttributeType::EcParams => self.0.ec_params.as_slice().into(),
            CkAttributeType::Value => Attr::ByteSlice(&[]),

            // Extra attributes that are not expected by the spec
            CkAttributeType::EcPoint => self.0.ec_point.as_slice().into(),

            _ => {
                return None;
            }
        })
    }
}

#[derive(Debug, Clone)]
struct RsaPrivateKeyData(RsaPublicKeyData);

impl RsaPrivateKeyData {
    fn attr(&self, ty: CkAttributeType) -> Option<Attr<'_>> {
        Some(match ty {
            // § 6.1.2 RSA private key objects
            // missing: PrivateExponent, Prime1, Prime2, Exponent1, Exponent2, Coefficient
            CkAttributeType::Modulus => self.0.modulus.as_slice().into(),
            CkAttributeType::PublicExponent => self.0.public_exponent.as_slice().into(),

            // Extra attributes that are not expected by the spec
            CkAttributeType::ModulusBits => self.0.modulus_bits.into(),
            CkAttributeType::Value => Attr::ByteSlice(&[]),

            _ => {
                return None;
            }
        })
    }
}

#[derive(Debug, Clone)]
struct SecretKeyData {
    allowed_mechanisms: Vec<CkMechanismType>,
    encrypt: bool,
    decrypt: bool,
}

impl SecretKeyData {
    fn attr(&self, ty: CkAttributeType) -> Option<Attr<'_>> {
        Some(match ty {
            // § 4.7.2 Key objects
            // missing: StartDate, EndDate, KeyGenMechanisms
            // for Id, see Object::attr
            CkAttributeType::KeyType => CkKeyType::GenericSecret.into(),
            CkAttributeType::Derive => false.into(),
            CkAttributeType::Local => false.into(),
            CkAttributeType::AllowedMechanisms => self.allowed_mechanisms.as_slice().into(),

            // § 4.10 Secret key objects
            // missing: CheckValue, WrapTemplate, UnwrapTemplate, DeriveTemplate
            CkAttributeType::Sensitive => true.into(),
            CkAttributeType::Encrypt => self.encrypt.into(),
            CkAttributeType::Decrypt => self.decrypt.into(),
            CkAttributeType::Sign => false.into(),
            CkAttributeType::Verify => false.into(),
            CkAttributeType::Wrap => false.into(),
            CkAttributeType::Unwrap => false.into(),
            CkAttributeType::Extractable => false.into(),
            CkAttributeType::AlwaysSensitive => true.into(),
            CkAttributeType::NeverExtractable => true.into(),
            CkAttributeType::WrapWithTrusted => false.into(),
            CkAttributeType::Trusted => false.into(),

            // § 6.8.2 Generic secret key objects
            CkAttributeType::Value => Attr::ByteSlice(&[]),
            CkAttributeType::ValueLen => 0.into(),

            // Extra attributes that are not expected by the spec
            CkAttributeType::AlwaysAuthenticate => false.into(),
            CkAttributeType::SignRecover => false.into(),
            CkAttributeType::VerifyRecover => false.into(),

            _ => {
                return None;
            }
        })
    }
}

#[derive(Debug, Clone)]
enum ClassData {
    Certificate(CertificateData),
    PublicKey(PublicKeyData),
    PrivateKey(PrivateKeyData),
    SecretKey(SecretKeyData),
}

impl ClassData {
    fn attr(&self, ty: CkAttributeType) -> Option<Attr<'_>> {
        match self {
            Self::Certificate(data) => data.attr(ty),
            Self::PublicKey(data) => data.attr(ty),
            Self::PrivateKey(data) => data.attr(ty),
            Self::SecretKey(data) => data.attr(ty),
        }
    }

    fn kind(&self) -> ObjectKind {
        match self {
            Self::Certificate(_) => ObjectKind::Certificate,
            Self::PublicKey(_) => ObjectKind::PublicKey,
            Self::PrivateKey(_) => ObjectKind::PrivateKey,
            Self::SecretKey(_) => ObjectKind::SecretKey,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Object {
    class: ClassData,
    pub id: NetHSMId,
    pub label: String,
    pub size: Option<usize>, // the size of the object in bytes
    pub mechanisms: Vec<KeyMechanism>,
}

impl Object {
    pub fn update(&mut self, id: Option<NetHSMId>, label: Option<String>) {
        info!("updating {} with id = {id:?}, label = {label:?}", self.id);
        if let Some(id) = id {
            self.id = id;
        }
        if let Some(label) = label {
            self.label = label;
        }
    }
}

struct KeyData {
    key_size: usize,
    public_key: PublicKeyData,
    private_key: PrivateKeyData,
}

fn configure_rsa(
    key_data: &PublicKey,
    mechanisms: &[KeyMechanism],
    allowed_mechanisms: Vec<CkMechanismType>,
) -> Result<KeyData, Error> {
    let data = RsaPublicKeyData::new(key_data)?;
    let size = data.modulus.len();

    let decrypt = mechanisms.iter().any(KeyMechanism::is_rsa_decryption);
    let sign = mechanisms.iter().any(KeyMechanism::is_rsa_signature);

    let private_key = PrivateKeyData {
        ty: PrivateKeyTypeData::Rsa(RsaPrivateKeyData(data.clone())),
        allowed_mechanisms,
        decrypt,
        sign,
    };
    let public_key = PublicKeyData {
        ty: PublicKeyTypeData::Rsa(data),
    };

    Ok(KeyData {
        key_size: size,
        public_key,
        private_key,
    })
}

fn configure_ec(
    key_data: &PublicKey,
    key_type: EcKeyType,
    allowed_mechanisms: Vec<CkMechanismType>,
) -> Result<KeyData, Error> {
    let public_key = EcPublicKeyData::new(key_data, key_type)?;
    let private_key = EcPrivateKeyData(public_key.clone());
    let (private_key, public_key) = match key_type {
        EcKeyType::Curve25519 => (
            PrivateKeyTypeData::EcEdwards(private_key),
            PublicKeyTypeData::EcEdwards(public_key),
        ),
        _ => (
            PrivateKeyTypeData::Ec(private_key),
            PublicKeyTypeData::Ec(public_key),
        ),
    };

    let private_key = PrivateKeyData {
        ty: private_key,
        allowed_mechanisms,
        decrypt: false,
        sign: true,
    };
    let public_key = PublicKeyData { ty: public_key };

    Ok(KeyData {
        key_size: key_type.key_size(),
        public_key,
        private_key,
    })
}

// should be an aes key ??
fn configure_generic(
    mechanisms: &[KeyMechanism],
    allowed_mechanisms: Vec<CkMechanismType>,
) -> SecretKeyData {
    let decrypt = mechanisms.contains(&KeyMechanism::AesDecryptionCbc);
    let encrypt = mechanisms.contains(&KeyMechanism::AesEncryptionCbc);
    SecretKeyData {
        allowed_mechanisms,
        decrypt,
        encrypt,
    }
}

pub fn from_key_data(key_data: PublicKey, id: NetHSMId) -> Result<Vec<Object>, Error> {
    let key_type = KeyType::try_from(key_data.r#type).map_err(|_| {
        error!(
            "Failed to create key with unsupported type {}",
            key_data.r#type
        );
        Error::KeyField(format!("Unsupported key type: {:?}", key_data.r#type))
    })?;

    let mechanisms: Vec<_> = key_data
        .mechanisms
        .iter()
        .copied()
        .flat_map(TryFrom::try_from)
        .collect();

    // TODO: filter duplicates
    let ck_mech_list: Vec<_> = mechanisms
        .iter()
        .flat_map(|mech| Mechanism::try_from(*mech).ok())
        .map(|m: Mechanism| m.ck_type())
        .collect();

    let key_attrs = match key_type {
        KeyType::Generic => {
            let data = configure_generic(&mechanisms, ck_mech_list);

            let secret = Object {
                class: ClassData::SecretKey(data),
                id,
                label: key_data.label.unwrap_or_default(),
                size: None,
                mechanisms,
            };

            return Ok(vec![secret]);
        }
        KeyType::Rsa => configure_rsa(&key_data, &mechanisms, ck_mech_list)?,
        KeyType::Ec(key_type) => configure_ec(&key_data, key_type, ck_mech_list)?,
    };

    let private_key = Object {
        class: ClassData::PrivateKey(key_attrs.private_key),
        id: id.clone(),
        label: key_data.label.clone().unwrap_or_default(),
        size: Some(key_attrs.key_size),
        mechanisms,
    };

    let public_key = Object {
        class: ClassData::PublicKey(key_attrs.public_key),
        id,
        label: key_data.label.unwrap_or_default(),
        size: Some(key_attrs.key_size),
        mechanisms: vec![],
    };

    Ok(vec![public_key, private_key])
}

pub fn from_cert_data(
    key_data: PublicKey,
    cert: Vec<u8>,
    key_id: NetHSMId,
    certificate_format: CertificateFormat,
) -> Result<Object, Error> {
    debug!("Loading certificate, expecting {certificate_format} encoding as per configuration");
    let (cert, cert_der) = match certificate_format {
        CertificateFormat::Der => (
            x509_cert::Certificate::from_der(&cert).map_err(Error::Der)?,
            cert,
        ),
        CertificateFormat::Pem => {
            let mut buf = Vec::new();
            let parsed_cert = x509_cert::Certificate::from_pem(&cert).map_err(Error::Der)?;
            parsed_cert.encode_to_vec(&mut buf).map_err(Error::Der)?;
            (parsed_cert, buf)
        }
    };

    let size = cert_der.len();
    let data = CertificateData::new(cert_der, &cert)?;
    Ok(Object {
        class: ClassData::Certificate(data),
        id: key_id,
        label: key_data.label.unwrap_or_default(),
        size: Some(size),
        mechanisms: vec![],
    })
}

impl Object {
    pub fn attr(&self, attr_type: CkAttributeType) -> Option<Attr<'_>> {
        Some(match attr_type {
            // § 4.2 Common attributes
            CkAttributeType::Class => CkObjectClass::from(self.kind()).into(),

            // § 4.4 Storage objects
            // missing: Copyable, Destroyable, UniqueId
            CkAttributeType::Token => true.into(),
            CkAttributeType::Private => self.private().into(),
            CkAttributeType::Modifiable => false.into(),
            CkAttributeType::Label => self.label.as_bytes().into(),

            // The ID is not a part of the shared attributes, but defined for all classes we
            // support, so we return it here too.
            CkAttributeType::Id => Pkcs11Id::from(&self.id).into(),

            _ => {
                // Class attributes
                return self.class.attr(attr_type);
            }
        })
    }

    pub fn kind(&self) -> ObjectKind {
        self.class.kind()
    }

    fn private(&self) -> bool {
        // TODO: this does not match the spec
        matches!(self.kind(), ObjectKind::SecretKey | ObjectKind::PrivateKey)
    }

    pub fn fill_attr_template(&self, tpl: &mut CkRawAttrTemplate) -> Result<(), Pkcs11Error> {
        let mut result = Ok(());

        for mut raw_attr in tpl.iter() {
            match self.attr(raw_attr.type_()) {
                Some(attr) => {
                    let sres = raw_attr.set_val_bytes(attr.as_bytes());
                    if matches!(sres, Err(attr::Error::BufTooSmall)) {
                        result = Err(Pkcs11Error::BufferTooSmall);
                        raw_attr.set_unavailable();
                    }
                }
                None => {
                    // rcode = cryptoki_sys::CKR_CRYPTOKI_ALREADY_INITIALIZED;
                    raw_attr.set_unavailable();
                }
            };
            debug!(
                "fill_attr_template: {:?} | result: {:?}",
                raw_attr.type_(),
                result
            );
        }

        result
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use base64ct::{Base64, Encoding as _};
    use config_file::CertificateFormat;
    use hex_literal::hex;
    use nethsm_sdk_rs::models::{KeyMechanism, KeyPublicData, KeyRestrictions, KeyType, PublicKey};

    use super::Attr;
    use crate::{
        backend::db::Object,
        ck::{CkAttributeType, CkMechanismType},
    };

    // example from the NetHSM API spec (PemCert)
    const CERT_PEM: &str = "
-----BEGIN CERTIFICATE-----
MIIEvDCCAqQCCQCZ9VKHZSKydDANBgkqhkiG9w0BAQsFADAgMQ4wDAYDVQQIDAVo
ZWxsbzEOMAwGA1UEBwwFaGVsbG8wHhcNMTgxMDMwMTI0MDQ3WhcNMTkxMDMwMTI0
MDQ3WjAgMQ4wDAYDVQQIDAVoZWxsbzEOMAwGA1UEBwwFaGVsbG8wggIiMA0GCSqG
SIb3DQEBAQUAA4ICDwAwggIKAoICAQC8WRImgeu4U6Yg5q0/SvoieQL5JwPHaCrN
6Cc0mj8pnzTBu/f0QYNentcnu0EclD99kla6/gdiJnt0b/IT23o37+t2n0BvEgVQ
MJxJ/BjIqSZCykq4SWHKia1OS7tJKE2Q/hgGq/RQJ0zecWKA9SuafXDt0plw0saz
P8ZosFyToMYnPB54SzXj4qeD5t2L2dOamTTyziw/GJDGdwssImEDfeWyMRRyHcIa
u9HNGaTxjCdBGzCR+PEX3ZHhGzl5iMlgtZUICgXMgAvFZHHEYNtyCW9ZzUB2ZKE2
nMbu8hbl7GXRCdJaAqlJfKiGp/WvbmrLhCzcwqhu4UnqGXOxeEQryrkPAbiLafqb
fPLHB7dr8OEGlUzp1SCHR1JxwdBVohuO2lL+O5nMD3ZVdVnh2F5Et6I9lO4w9+5n
aI6pmO4oy9PsqKvUjxVnEeo1Ee1n9o/4T6fe6XBIQLPqEmy2IXynZP0eJn1Yu9SF
TkTSmJ+jRiU7EMaagQrM4Ds5seVNVWKOvUjDQCV+QRZaaPcrkMoFtjLCVMhLgy7M
/Dfl63qCcdVkPwdbI/apjfG8qMrez4k3qAZDYgS3fujyuq9wv7xbq2+o0Ck4Ono2
mMAA6JDSZr8XwR3ac/UK1KGv+weh1fOVO+c6mSN9M+W1MtkJS+i4/Aj2yDCJzVk3
GZpd5/E6WwIDAQABMA0GCSqGSIb3DQEBCwUAA4ICAQAB+8+1dk20P6R+RvDRs1mo
e1CegaPH2bl9t1WVuXJIUkrIGDceVr5f19pcaNQRYwZuoQd8VQXCZUpWbo//TWxl
ItS3prQgcrfcTi7gCzp1+q1bZk6H21tzESDJTXPFp019/ypdUB4Jsty7qQL73sE3
nj67DH+srPCknAhfFag0dPOOjAY19IrIomtBMlvYNpb5XupEUAQFCjk6VdLVAzzl
M5Swj+kmLA0OUHTF2zAwj2k+B9RAkbetu/lXLwUiiQNG00j8YP03lErxDd29m2jl
NFlSn8YYsgzmihF5fUFTJXP5tS7lF4FnLNbw9pfdeVZBT1uTOcckmFv6n6edttZS
FhC70hBB8tFFtemGFquZ0N7w8O7DmIYI936n283rzxyuWdi+JqOUQ0KzpGbFOP3t
AOdVcx/JW8kjDdWRcRDr85M4MnkG6HEzW4uzGBtxBplL7KH0L8LX+lx6ySjIrbRD
QtwBxwZGtHZJAqskO6vobzzybCKuVUaQwkPrQsK5iLA6Nn1Yxu6XmtlvoPeNIc63
Pa3ix8vNFbBTtS6iBdbOPse5qgRV0DC94ocedzKw4QzQRa5REIniJ2X8hVoVAcBh
3nQKyZApl2I/pZMlbZ0Cg5yxjhBaxKwci7jyoMerMMo2EdbZN87gP+2x6tKuY1MO
35mqzHn+FjWq0eAtpzhO5Q==
-----END CERTIFICATE-----";
    const CERT_SUBJECT: &[u8] =
        &hex!("3020310e300c06035504080c0568656c6c6f310e300c06035504070c0568656c6c6f");
    const CERT_ISSUER: &[u8] = CERT_SUBJECT;
    const CERT_SERIAL_NUMBER: &[u8] = &hex!("02090099f552876522b274");

    const RSA_KEY_MODULUS: &[u8] = &hex!("de8b5cf06b90f5be959d30f3fe1ab728075fa67c6958500d0c30092fbd317a894af74f0a973ee4a617badeb44b70c065339418d7aa431717f2ee2e4f8013aa5423325c39dab01db79dae7d01d526499b640435f3d789e943142e21892ebdb37b45db768b0092a990450d51810d343499c705f77c01ba62c5ed28e14b23c037c1359ac9433496c4e0e4eb9179cb053f49c62d0878e89f78d2e94fc17d562c558e242b1e18f1ae5fa6fba5768b93141126f2b01bcba029589fc358430e90e8487c296da9f7664c4caa10725a1c3d4481e3ca5e5265c940f4cbbaa2471775ffaf99331c90746b68a764be4e3a3ccee9a5e34086248d6d375e7bf5ca4de25ef73611b8eac9585c25956e76845e41259ad674b774fd231adc8470764f8faa478dd6b7ef573169c14f6e2dc6cb852a3cf0152175713cb869287c57db0e3d7c04226327521b3e0b8973f4ee7b7d2820d832c6280ed95c9bd81189540922a0472c5fb0833c8d91e567c70808c9ed4c9f6490f88fa9f7ba3c179371ce5a30f61a3b61bf6a5551354f3ae816b7ded45a90bfd378f234e1745984065c2b91a9e22eea438388f50e279003dcf55d15a3eee7a7ce854e990299b5d7b9591a7a8919746a7058f37f530b8664cfb129e8cd86850fb3b387ee2f12cae8b422f3943f8065c85b3b9b2223640f73bac6c61d026229d923f762777fed1d080a38bd9157fb78d886b68f");
    const RSA_KEY_PUBLIC_EXPONENT: &[u8] = &hex!("010001");

    const EC_KEY_DATA: &str =
        "BEOd6komOh7iaKJGoOJlmnEGyXPru2D4c46K1I11VKPnoUjTaneez4Xhb+fJWQKzQalkqNBmhehZK3AwH6hecvg=";
    const EC_KEY_PARAMS: &[u8] = &hex!("06082a8648ce3d030107");
    const EC_KEY_POINT: &[u8] = &hex!("044104439dea4a263a1ee268a246a0e2659a7106c973ebbb60f8738e8ad48d7554a3e7a148d36a779ecf85e16fe7c95902b341a964a8d06685e8592b70301fa85e72f8");

    fn aes_key(label: &str, encrypt: bool, decrypt: bool) -> PublicKey {
        let mut mechanisms = Vec::new();
        if encrypt {
            mechanisms.push(KeyMechanism::AesEncryptionCbc);
        }
        if decrypt {
            mechanisms.push(KeyMechanism::AesDecryptionCbc);
        }
        let mut public_key =
            PublicKey::new(mechanisms, KeyType::Generic, KeyRestrictions::new(), 0);
        public_key.label = Some(label.to_owned());
        public_key
    }

    fn ec_key(label: &str) -> PublicKey {
        let mut public_key = PublicKey::new(
            vec![KeyMechanism::EcdsaSignature],
            KeyType::EcP256,
            KeyRestrictions::new(),
            0,
        );
        let mut public_data = KeyPublicData::new();
        public_data.data = Some(EC_KEY_DATA.to_owned());
        public_key.public = Some(Box::new(public_data));
        public_key.label = Some(label.to_owned());
        public_key
    }

    fn rsa_key(label: &str, decrypt: bool, sign: bool) -> PublicKey {
        let mut mechanisms = Vec::new();
        if decrypt {
            mechanisms.push(KeyMechanism::RsaDecryptionPkcs1);
        }
        if sign {
            mechanisms.push(KeyMechanism::RsaSignaturePkcs1);
        }
        let mut public_key = PublicKey::new(mechanisms, KeyType::Rsa, KeyRestrictions::new(), 0);
        let mut public_data = KeyPublicData::new();
        public_data.modulus = Some(Base64::encode_string(RSA_KEY_MODULUS));
        public_data.public_exponent = Some(Base64::encode_string(RSA_KEY_PUBLIC_EXPONENT));
        public_key.public = Some(Box::new(public_data));
        public_key.label = Some(label.to_owned());
        public_key
    }

    fn check_object(
        object: &Object,
        bool_attrs: &[(CkAttributeType, bool)],
        bytes_attrs: &[(CkAttributeType, &[u8])],
        ulong_attrs: &[(CkAttributeType, cryptoki_sys::CK_ULONG)],
        other_attrs: &[CkAttributeType],
    ) {
        for (attr, value) in bool_attrs {
            assert_eq!(
                object.attr(*attr),
                Some(Attr::from(*value)),
                "attr = {attr:?}"
            );
        }
        for (attr, value) in bytes_attrs {
            assert_eq!(
                object.attr(*attr),
                Some(Attr::Bytes((*value).to_owned())),
                "attr = {attr:?}"
            );
        }
        for (attr, value) in ulong_attrs {
            assert_eq!(
                object.attr(*attr),
                Some(Attr::from(*value)),
                "attr = {attr:?}"
            );
        }

        let expected_attrs: HashSet<_> = bool_attrs
            .iter()
            .map(|(attr, _)| *attr)
            .chain(bytes_attrs.iter().map(|(attr, _)| *attr))
            .chain(ulong_attrs.iter().map(|(attr, _)| *attr))
            .chain(other_attrs.iter().copied())
            .collect();
        let attrs: HashSet<_> = CkAttributeType::SUPPORTED
            .iter()
            .copied()
            .filter(|a| object.attr(*a).is_some())
            .collect();
        let diff: HashSet<_> = attrs.symmetric_difference(&expected_attrs).collect();
        assert_eq!(
            diff,
            HashSet::new(),
            "\nexp = {expected_attrs:?}\nact = {attrs:?}"
        );
    }

    #[test]
    fn test_aes_key_object() {
        for encrypt in [true, false] {
            for decrypt in [true, false] {
                let id = "test";
                let objects = super::from_key_data(
                    aes_key(id, encrypt, decrypt),
                    id.to_owned().try_into().unwrap(),
                )
                .unwrap();
                let [secret_key] = objects.as_slice() else {
                    unreachable!();
                };
                check_object(
                    secret_key,
                    &[
                        (CkAttributeType::Local, false),
                        (CkAttributeType::Modifiable, false),
                        (CkAttributeType::Token, true),
                        (CkAttributeType::AlwaysAuthenticate, false),
                        (CkAttributeType::Sensitive, true),
                        (CkAttributeType::AlwaysSensitive, true),
                        (CkAttributeType::Extractable, false),
                        (CkAttributeType::NeverExtractable, true),
                        (CkAttributeType::Private, true),
                        (CkAttributeType::VerifyRecover, false),
                        (CkAttributeType::Trusted, false),
                        (CkAttributeType::Wrap, false),
                        (CkAttributeType::Derive, false),
                        (CkAttributeType::Decrypt, decrypt),
                        (CkAttributeType::Encrypt, encrypt),
                        (CkAttributeType::Verify, false),
                        (CkAttributeType::Sign, false),
                        (CkAttributeType::SignRecover, false),
                        (CkAttributeType::Unwrap, false),
                        (CkAttributeType::WrapWithTrusted, false),
                    ],
                    &[
                        (CkAttributeType::Id, id.as_bytes()),
                        (CkAttributeType::Label, id.as_bytes()),
                        (CkAttributeType::Value, &[]),
                    ],
                    &[
                        (CkAttributeType::Class, cryptoki_sys::CKO_SECRET_KEY),
                        (CkAttributeType::KeyType, cryptoki_sys::CKK_GENERIC_SECRET),
                        (CkAttributeType::ValueLen, 0),
                    ],
                    &[CkAttributeType::AllowedMechanisms],
                );

                let mut mechanisms = Vec::new();
                if encrypt {
                    mechanisms.push(CkMechanismType::AesCbc);
                }
                if decrypt {
                    mechanisms.push(CkMechanismType::AesCbc);
                }
                assert_eq!(
                    secret_key.attr(CkAttributeType::AllowedMechanisms),
                    Some(Attr::from(mechanisms.as_slice()))
                );
            }
        }
    }

    #[test]
    fn test_ec_key_objects() {
        let id = "test";
        let objects = super::from_key_data(ec_key(id), id.to_owned().try_into().unwrap()).unwrap();
        let [public_key, private_key] = objects.as_slice() else {
            unreachable!();
        };
        check_object(
            private_key,
            &[
                (CkAttributeType::Local, false),
                (CkAttributeType::Modifiable, false),
                (CkAttributeType::Token, true),
                (CkAttributeType::AlwaysAuthenticate, false),
                (CkAttributeType::Sensitive, true),
                (CkAttributeType::AlwaysSensitive, true),
                (CkAttributeType::Extractable, false),
                (CkAttributeType::NeverExtractable, true),
                (CkAttributeType::Private, true),
                (CkAttributeType::VerifyRecover, false),
                (CkAttributeType::Trusted, false),
                (CkAttributeType::Wrap, false),
                (CkAttributeType::Derive, false),
                (CkAttributeType::Decrypt, false),
                (CkAttributeType::Sign, true),
                (CkAttributeType::SignRecover, false),
                (CkAttributeType::Unwrap, false),
                (CkAttributeType::WrapWithTrusted, false),
            ],
            &[
                (CkAttributeType::Id, id.as_bytes()),
                (CkAttributeType::Label, id.as_bytes()),
                (CkAttributeType::Value, &[]),
                (CkAttributeType::EcParams, EC_KEY_PARAMS),
                (CkAttributeType::EcPoint, EC_KEY_POINT),
            ],
            &[
                (CkAttributeType::Class, cryptoki_sys::CKO_PRIVATE_KEY),
                (CkAttributeType::AllowedMechanisms, cryptoki_sys::CKM_ECDSA),
                (CkAttributeType::KeyType, cryptoki_sys::CKK_EC),
            ],
            &[],
        );
        check_object(
            public_key,
            &[
                (CkAttributeType::Local, false),
                (CkAttributeType::Modifiable, false),
                (CkAttributeType::Token, true),
                (CkAttributeType::AlwaysAuthenticate, false),
                (CkAttributeType::Sensitive, false),
                (CkAttributeType::AlwaysSensitive, false),
                (CkAttributeType::Extractable, false),
                (CkAttributeType::NeverExtractable, false),
                (CkAttributeType::Private, false),
                (CkAttributeType::VerifyRecover, false),
                (CkAttributeType::Trusted, false),
                (CkAttributeType::Wrap, false),
                (CkAttributeType::Derive, false),
                (CkAttributeType::Decrypt, false),
                (CkAttributeType::Encrypt, false),
                (CkAttributeType::Verify, false),
                (CkAttributeType::Sign, false),
                (CkAttributeType::SignRecover, false),
                (CkAttributeType::Unwrap, false),
                (CkAttributeType::WrapWithTrusted, false),
            ],
            &[
                (CkAttributeType::Id, id.as_bytes()),
                (CkAttributeType::Label, id.as_bytes()),
                (CkAttributeType::Value, &[]),
                (CkAttributeType::EcParams, EC_KEY_PARAMS),
                (CkAttributeType::EcPoint, EC_KEY_POINT),
                (CkAttributeType::AllowedMechanisms, &[]),
            ],
            &[
                (CkAttributeType::Class, cryptoki_sys::CKO_PUBLIC_KEY),
                (CkAttributeType::KeyType, cryptoki_sys::CKK_EC),
            ],
            &[],
        );
    }

    #[test]
    fn test_rsa_key_objects() {
        for decrypt in [true, false] {
            for sign in [true, false] {
                let id = "test";
                let objects = super::from_key_data(
                    rsa_key(id, decrypt, sign),
                    id.to_owned().try_into().unwrap(),
                )
                .unwrap();
                let [public_key, private_key] = objects.as_slice() else {
                    unreachable!();
                };
                check_object(
                    private_key,
                    &[
                        (CkAttributeType::Local, false),
                        (CkAttributeType::Modifiable, false),
                        (CkAttributeType::Token, true),
                        (CkAttributeType::AlwaysAuthenticate, false),
                        (CkAttributeType::Sensitive, true),
                        (CkAttributeType::AlwaysSensitive, true),
                        (CkAttributeType::Extractable, false),
                        (CkAttributeType::NeverExtractable, true),
                        (CkAttributeType::Private, true),
                        (CkAttributeType::VerifyRecover, false),
                        (CkAttributeType::Trusted, false),
                        (CkAttributeType::Wrap, false),
                        (CkAttributeType::Derive, false),
                        (CkAttributeType::Decrypt, decrypt),
                        (CkAttributeType::Sign, sign),
                        (CkAttributeType::SignRecover, false),
                        (CkAttributeType::Unwrap, false),
                        (CkAttributeType::WrapWithTrusted, false),
                    ],
                    &[
                        (CkAttributeType::Id, id.as_bytes()),
                        (CkAttributeType::Label, id.as_bytes()),
                        (CkAttributeType::Value, &[]),
                        (CkAttributeType::Modulus, RSA_KEY_MODULUS),
                        (CkAttributeType::PublicExponent, RSA_KEY_PUBLIC_EXPONENT),
                    ],
                    &[
                        (CkAttributeType::Class, cryptoki_sys::CKO_PRIVATE_KEY),
                        (CkAttributeType::KeyType, cryptoki_sys::CKK_RSA),
                        (CkAttributeType::ModulusBits, 4096),
                    ],
                    &[CkAttributeType::AllowedMechanisms],
                );
                check_object(
                    public_key,
                    &[
                        (CkAttributeType::Local, false),
                        (CkAttributeType::Modifiable, false),
                        (CkAttributeType::Token, true),
                        (CkAttributeType::AlwaysAuthenticate, false),
                        (CkAttributeType::Sensitive, false),
                        (CkAttributeType::AlwaysSensitive, false),
                        (CkAttributeType::Extractable, false),
                        (CkAttributeType::NeverExtractable, false),
                        (CkAttributeType::Private, false),
                        (CkAttributeType::VerifyRecover, false),
                        (CkAttributeType::Trusted, false),
                        (CkAttributeType::Wrap, false),
                        (CkAttributeType::Derive, false),
                        (CkAttributeType::Decrypt, false),
                        (CkAttributeType::Encrypt, false),
                        (CkAttributeType::Verify, false),
                        (CkAttributeType::Sign, false),
                        (CkAttributeType::SignRecover, false),
                        (CkAttributeType::Unwrap, false),
                        (CkAttributeType::WrapWithTrusted, false),
                    ],
                    &[
                        (CkAttributeType::Id, id.as_bytes()),
                        (CkAttributeType::Label, id.as_bytes()),
                        (CkAttributeType::Value, &[]),
                        (CkAttributeType::Modulus, RSA_KEY_MODULUS),
                        (CkAttributeType::PublicExponent, RSA_KEY_PUBLIC_EXPONENT),
                        (CkAttributeType::AllowedMechanisms, &[]),
                    ],
                    &[
                        (CkAttributeType::Class, cryptoki_sys::CKO_PUBLIC_KEY),
                        (CkAttributeType::KeyType, cryptoki_sys::CKK_RSA),
                        (CkAttributeType::ModulusBits, 4096),
                    ],
                    &[],
                );

                let mut mechanisms = Vec::new();
                if decrypt {
                    mechanisms.push(CkMechanismType::RsaPkcs);
                }
                if sign {
                    mechanisms.push(CkMechanismType::RsaPkcs);
                }
                assert_eq!(
                    private_key.attr(CkAttributeType::AllowedMechanisms),
                    Some(Attr::from(mechanisms.as_slice()))
                );
            }
        }
    }

    #[test]
    fn test_cert_object() {
        let id = "test";
        let cert = super::from_cert_data(
            rsa_key(id, true, true),
            CERT_PEM.trim().as_bytes().to_owned(),
            id.to_owned().try_into().unwrap(),
            CertificateFormat::Pem,
        )
        .unwrap();
        check_object(
            &cert,
            &[
                (CkAttributeType::Local, true),
                (CkAttributeType::Modifiable, false),
                (CkAttributeType::Token, true),
                (CkAttributeType::AlwaysAuthenticate, false),
                (CkAttributeType::Sensitive, false),
                (CkAttributeType::AlwaysSensitive, false),
                (CkAttributeType::Extractable, false),
                (CkAttributeType::NeverExtractable, true),
                (CkAttributeType::Private, false),
                (CkAttributeType::Trusted, true),
            ],
            &[
                (CkAttributeType::Id, id.as_bytes()),
                (CkAttributeType::Label, id.as_bytes()),
                (CkAttributeType::Subject, CERT_SUBJECT),
                (CkAttributeType::Issuer, CERT_ISSUER),
                (CkAttributeType::SerialNumber, CERT_SERIAL_NUMBER),
            ],
            &[
                (CkAttributeType::Class, cryptoki_sys::CKO_CERTIFICATE),
                (
                    CkAttributeType::KeyGenMechanism,
                    cryptoki_sys::CK_UNAVAILABLE_INFORMATION,
                ),
                (CkAttributeType::CertificateType, cryptoki_sys::CKC_X_509),
                (
                    CkAttributeType::CertificateCategory,
                    cryptoki_sys::CK_CERTIFICATE_CATEGORY_UNSPECIFIED,
                ),
                (CkAttributeType::ValueLen, 0x04c0),
            ],
            &[CkAttributeType::Value],
        );
    }
}

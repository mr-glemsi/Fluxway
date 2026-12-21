use super::*;
use base64::{engine::general_purpose::STANDARD, Engine};
use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey};
use rustls::{
    client::danger::*, crypto::ring, pki_types::*, DigitallySignedStruct, Error, SignatureScheme,
};
#[derive(Debug)]
struct Pin(Vec<u8>);
impl ServerCertVerifier for Pin {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let cert = rustls::server::ParsedCertificate::try_from(leaf)?;
        if cert.subject_public_key_info().as_ref() != self.0 {
            return Err(Error::General("WARP SPKI mismatch".into()));
        }
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::General("TLS 1.3 required".into()))
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        s: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls13_signature(
            m,
            c,
            s,
            &provider().signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}
pub fn client(c: &Config, alpn: &[u8]) -> Result<rustls::ClientConfig> {
    use rustls::pki_types::pem::PemObject;
    let pin = SubjectPublicKeyInfoDer::from_pem_slice(c.endpoint_pub_key.as_bytes())?;
    let raw = STANDARD.decode(c.private_key.trim())?;
    let key = p256::SecretKey::from_sec1_der(&raw)
        .or_else(|_| p256::SecretKey::from_pkcs8_der(&raw))
        .map_err(|_| anyhow::anyhow!("invalid P-256 identity"))?;
    let pk = PrivatePkcs8KeyDer::from(
        key.to_pkcs8_der()
            .map_err(|_| anyhow::anyhow!("PKCS8 conversion"))?
            .as_bytes()
            .to_vec(),
    );
    let pair = rcgen::KeyPair::from_pkcs8_der_and_sign_algo(&pk, &rcgen::PKCS_ECDSA_P256_SHA256)?;
    let mut params = rcgen::CertificateParams::default();
    params.distinguished_name = rcgen::DistinguishedName::new();
    let cert = params.self_signed(&pair)?;
    let mut tls = rustls::ClientConfig::builder_with_provider(provider().into())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(std::sync::Arc::new(Pin(pin.as_ref().to_vec())))
        .with_client_auth_cert(vec![cert.der().clone()], pk.into())?;
    tls.alpn_protocols = vec![alpn.to_vec()];
    Ok(tls)
}

// Ring is deliberately selected for the cached Windows backend. No PQ negotiation.
#[expect(deprecated, reason = "rustls 0.23 Ring provider has no PQ support")]
pub(super) fn provider() -> rustls::crypto::CryptoProvider {
    ring::default_provider()
}

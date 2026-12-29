// Known-answer tests for the BLS12-381 (de)serialization / add / mul code the fuzz targets exercise.
use bls_fuzz::{blst_helpers, milagro_helpers};

const G1_GEN: &str = "97f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb";
const G1_2GEN: &str = "a572cbea904d67468808c8eb50a9450c9721db309128012543902d0ac358a62ae28f75bb8f1c7c42c39a8c5529bf0f4e";
const G2_GEN: &str = "93e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb8";

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}
fn scalar(n: u8) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[31] = n;
    b
}

#[test]
fn blst_g1_roundtrip() {
    let g = unhex(G1_GEN);
    let pk = blst::min_pk::PublicKey::uncompress(&g).unwrap();
    assert_eq!(pk.compress().to_vec(), g);
}

#[test]
fn blst_g2_roundtrip() {
    let g = unhex(G2_GEN);
    let sig = blst::min_pk::Signature::uncompress(&g).unwrap();
    assert_eq!(sig.compress().to_vec(), g);
}

#[test]
fn blst_rejects_garbage() {
    assert!(blst::min_pk::PublicKey::uncompress(&[0xffu8; 48]).is_err());
    assert!(blst::min_pk::PublicKey::uncompress(&[0u8; 47]).is_err());
}

#[test]
fn milagro_g1_roundtrip() {
    let g = unhex(G1_GEN);
    let p = milagro_helpers::decompress_g1(&g).unwrap();
    assert_eq!(milagro_helpers::compress_g1(&p).to_vec(), g);
    assert!(milagro_helpers::decompress_g1(&g[..47]).is_err());
}

#[test]
fn milagro_g2_roundtrip() {
    let g = unhex(G2_GEN);
    let p = milagro_helpers::decompress_g2(&g).unwrap();
    assert_eq!(milagro_helpers::compress_g2(&p).to_vec(), g);
}

#[test]
fn milagro_scalar_mul_g1() {
    use amcl::bls381::bls381::utils::secret_key_from_bytes;
    use core::ops::Mul;
    let p = milagro_helpers::decompress_g1(&unhex(G1_GEN)).unwrap();
    let k = secret_key_from_bytes(&scalar(2)).unwrap();
    let c = p.mul(&k);
    assert_eq!(milagro_helpers::compress_g1(&c).to_vec(), unhex(G1_2GEN));
}

#[test]
fn blst_scalar_mul_g1() {
    let pk = blst::min_pk::PublicKey::uncompress(&unhex(G1_GEN)).unwrap();
    let sk = blst::min_pk::SecretKey::deserialize(&scalar(2)).unwrap();
    let c = blst_helpers::mul_scalar_g1(&pk, &sk);
    assert_eq!(c.compress().to_vec(), unhex(G1_2GEN));
}

#[test]
fn blst_add_g1() {
    use blst::min_pk::{AggregatePublicKey, PublicKey};
    let pk = PublicKey::uncompress(&unhex(G1_GEN)).unwrap();
    let mut agg = AggregatePublicKey::from_public_key(&pk);
    agg.add_public_key(&pk);
    assert_eq!(PublicKey::from_aggregate(&agg).compress().to_vec(), unhex(G1_2GEN));
}

#[test]
fn zkcrypto_g1_roundtrip() {
    let mut a = [0u8; 48];
    a.copy_from_slice(&unhex(G1_GEN));
    let p = bls12_381::G1Affine::from_compressed(&a).unwrap();
    assert_eq!(p.to_compressed().to_vec(), a.to_vec());
}

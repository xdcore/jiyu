//! Proton's SRP, as ProtonMail/go-srp computes it for auth versions 3 and 4: the proofs of a login,
//! with the check first that the modulus the server sent is the one Proton signed (its clear-signed
//! OpenPGP message, Proton's EdDSA modulus key). Numbers are little-endian, 2048 bits.

use base64::Engine as _;
use boring::bn::{BigNum, BigNumContext, BigNumRef};
use boring::sha::{sha256, sha512};

const BITS: usize = 2048;
/// go-srp's modulusPubkey: the Ed25519 key of its first packet
const MODULUS_KEY: [u8; 32] = [
    0x16, 0xea, 0xd6, 0x5d, 0x7c, 0x23, 0x4d, 0xe9, 0xaa, 0x8c, 0x3e, 0xc2, 0x5e, 0x35, 0xd5, 0xc8, 0xa7, 0xf4, 0xa1, 0xfe, 0xe7, 0xf4, 0x2b, 0x66,
    0x2f, 0xcb, 0xfd, 0x7a, 0x79, 0x33, 0x82, 0x01,
];

pub struct Proofs {
    pub client_ephemeral: Vec<u8>,
    pub client_proof: Vec<u8>,
    pub expected_server_proof: Vec<u8>,
}

fn b64(text: &str) -> Result<Vec<u8>, String> {
    base64::engine::general_purpose::STANDARD.decode(text.trim()).map_err(|e| format!("SRP: {e}"))
}

/// go-srp's expandHash: four SHA-512s, of data with 0, 1, 2 and 3 after it.
fn expand_hash(data: &[u8]) -> Vec<u8> {
    (0u8..4).flat_map(|i| sha512(&[data, &[i]].concat())).collect()
}

/// The modulus of a clear-signed message (go-srp readClearSignedMessage), its signature checked.
pub fn modulus(signed: &str) -> Result<Vec<u8>, String> {
    let bad = || "SRP: the modulus is not the one Proton signed".to_string();
    let text = signed.replace("\r\n", "\n");
    let body = text.strip_prefix("-----BEGIN PGP SIGNED MESSAGE-----\n").ok_or_else(bad)?;
    let (headers, rest) = body.split_once("\n\n").ok_or_else(bad)?;
    if !headers.lines().all(|h| h == "Hash: SHA256") {
        return Err(bad());
    }
    let (message, armor) = rest.split_once("\n-----BEGIN PGP SIGNATURE-----\n").ok_or_else(bad)?;
    let armor = armor.trim_end().strip_suffix("-----END PGP SIGNATURE-----").ok_or_else(bad)?;
    let (_, armored) = armor.split_once("\n\n").ok_or_else(bad)?;
    let encoded: String = armored.lines().take_while(|l| !l.starts_with('=')).collect();
    let packet = b64(&encoded).map_err(|_| bad())?;
    // the signed text: lines dash-escaped, trailing spaces gone, CRLF between them (RFC 4880 7.1)
    let lines: Vec<&str> = message.lines().map(|l| l.strip_prefix("- ").unwrap_or(l).trim_end_matches([' ', '\t'])).collect();
    let canonical = lines.join("\r\n");

    // one signature packet: new format (tag 2) or old
    let (body, _) = match packet.first() {
        Some(0xc2) => match packet.get(1) {
            Some(&n) if n < 192 => (packet.get(2..2 + usize::from(n)).ok_or_else(bad)?, ()),
            _ => return Err(bad()),
        },
        Some(&b) if b & 0xfc == 0x88 => match b & 3 {
            0 => (packet.get(2..2 + usize::from(packet[1])).ok_or_else(bad)?, ()),
            1 => (packet.get(3..3 + usize::from(u16::from_be_bytes([packet[1], packet[2]]))).ok_or_else(bad)?, ()),
            _ => return Err(bad()),
        },
        _ => return Err(bad()),
    };
    // v4, canonical text, EdDSA, SHA-256
    if body.get(..4) != Some(&[4, 0x01, 22, 8]) {
        return Err(bad());
    }
    let hashed = 6 + usize::from(u16::from_be_bytes([body[4], body[5]]));
    let unhashed = usize::from(u16::from_be_bytes([*body.get(hashed).ok_or_else(bad)?, *body.get(hashed + 1).ok_or_else(bad)?]));
    let mut at = hashed + 2 + unhashed + 2;
    let digest = sha256(&[canonical.as_bytes(), &body[..hashed], &[4, 0xff], &(hashed as u32).to_be_bytes()].concat());
    if body.get(at - 2..at) != Some(&digest[..2]) {
        return Err(bad());
    }
    let mut signature = [0u8; 64];
    for half in signature.chunks_mut(32) {
        let bits = usize::from(u16::from_be_bytes([*body.get(at).ok_or_else(bad)?, *body.get(at + 1).ok_or_else(bad)?]));
        let n = bits.div_ceil(8);
        let mpi = body.get(at + 2..at + 2 + n).filter(|_| n <= 32).ok_or_else(bad)?;
        half[32 - n..].copy_from_slice(mpi);
        at += 2 + n;
    }
    if unsafe { boring_sys::ED25519_verify(digest.as_ptr(), digest.len(), signature.as_ptr(), MODULUS_KEY.as_ptr()) } != 1 {
        return Err(bad());
    }
    b64(&lines.join("\n"))
}

/// go-srp's hashPasswordVersion3: bcrypt ($2y$, cost 10) with the salt and "proton", then expanded with the modulus.
fn hash_password(password: &[u8], salt: &[u8], modulus: &[u8]) -> Result<Vec<u8>, String> {
    let salt: [u8; 16] = [salt, b"proton"].concat().try_into().map_err(|_| "SRP: a salt that is not 10 bytes".to_string())?;
    let crypted = bcrypt::hash_with_salt(password, 10, salt).map_err(|e| format!("SRP: {e}"))?.format_for_version(bcrypt::Version::TwoY);
    Ok(expand_hash(&[crypted.as_bytes(), modulus].concat()))
}

fn number(little_endian: &[u8]) -> Result<BigNum, String> {
    let mut big = little_endian.to_vec();
    big.reverse();
    BigNum::from_slice(&big).map_err(|e| e.to_string())
}

fn bytes(n: &BigNumRef) -> Result<Vec<u8>, String> {
    let mut v = n.to_vec_padded(BITS / 8).map_err(|e| e.to_string())?;
    v.reverse();
    Ok(v)
}

/// The proofs of a login (go-srp NewAuth and GenerateProofs) from /auth/v4/info's answer.
pub fn proofs(version: i64, password: &[u8], salt: &str, signed_modulus: &str, server_ephemeral: &str) -> Result<Proofs, String> {
    if !(3..=4).contains(&version) {
        // shortcut: versions 0 to 2 (accounts from before 2018) are left out; port go-srp's hashPasswordVersion0-2 if one shows up
        return Err(format!("SRP: auth version {version}"));
    }
    let modulus = modulus(signed_modulus)?;
    let hashed = hash_password(password, &b64(salt)?, &modulus)?;
    let n = number(&modulus)?;
    let mut ctx = BigNumContext::new().map_err(|e| e.to_string())?;
    // a secret in [2·BITS, N-1), as go-srp's generateClientEphemeral
    loop {
        let mut secret = vec![0u8; BITS / 8];
        getrandom::fill(&mut secret).map_err(|e| e.to_string())?;
        let s = number(&secret)?;
        let mut top = BigNum::new().map_err(|e| e.to_string())?;
        top.checked_sub(&n, &BigNum::from_u32(1).unwrap()).map_err(|e| e.to_string())?;
        if s.ucmp(&BigNum::from_u32(2 * BITS as u32).unwrap()).is_gt() && s.ucmp(&top).is_lt() {
            match proofs_with(&secret, &hashed, &modulus, &b64(server_ephemeral)?, &mut ctx) {
                Err(e) if e == "zero scrambling" => continue,
                r => return r,
            }
        }
    }
}

fn proofs_with(secret: &[u8], hashed: &[u8], modulus: &[u8], server_ephemeral: &[u8], ctx: &mut BigNumContext) -> Result<Proofs, String> {
    let e = |e: boring::error::ErrorStack| e.to_string();
    let one = BigNum::from_u32(1).map_err(e)?;
    let g = BigNum::from_u32(2).map_err(e)?;
    let n = number(modulus)?;
    let b = number(server_ephemeral)?;
    let mut n1 = BigNum::new().map_err(e)?;
    n1.checked_sub(&n, &one).map_err(e)?;
    // go-srp checkParams: 2048 bits, 3 mod 8, B in (1, N-1), N a safe prime with g of order (N-1)/2·2
    let mut half = BigNum::new().map_err(e)?;
    half.rshift1(&n).map_err(e)?;
    let mut check = BigNum::new().map_err(e)?;
    check.mod_exp(&g, &half, &n, ctx).map_err(e)?;
    if n.num_bits() != BITS as i32
        || !(n.is_bit_set(0) && n.is_bit_set(1) && !n.is_bit_set(2))
        || b.ucmp(&one).is_le()
        || b.ucmp(&n1).is_ge()
        || !half.is_prime(10, ctx).map_err(e)?
        || check.ucmp(&n1).is_ne()
    {
        return Err("SRP: the server's numbers are not a safe group".into());
    }
    let a = number(secret)?;
    let mut big_a = BigNum::new().map_err(e)?;
    big_a.mod_exp(&g, &a, &n, ctx).map_err(e)?;
    let client_ephemeral = bytes(&big_a)?;
    let u = number(&expand_hash(&[&client_ephemeral[..], server_ephemeral].concat()))?;
    if u.num_bits() == 0 {
        return Err("zero scrambling".into());
    }
    // k = H(g | N) mod N, in (1, N-1)
    let mut k = number(&expand_hash(&[bytes(&g)?, modulus.to_vec()].concat()))?;
    let raw_k = k.to_owned().map_err(e)?;
    k.nnmod(&raw_k, &n, ctx).map_err(e)?;
    if k.ucmp(&one).is_le() || k.ucmp(&n1).is_ge() {
        return Err("SRP: the multiplier is out of bounds".into());
    }
    let x = number(hashed)?;
    // S = (B - k·g^x)^(u·x + a mod N-1) mod N
    let (mut gx, mut kgx, mut base) = (BigNum::new().map_err(e)?, BigNum::new().map_err(e)?, BigNum::new().map_err(e)?);
    gx.mod_exp(&g, &x, &n, ctx).map_err(e)?;
    kgx.mod_mul(&k, &gx, &n, ctx).map_err(e)?;
    base.mod_sub(&b, &kgx, &n, ctx).map_err(e)?;
    let (mut ux, mut exponent, mut shared) = (BigNum::new().map_err(e)?, BigNum::new().map_err(e)?, BigNum::new().map_err(e)?);
    ux.mod_mul(&u, &x, &n1, ctx).map_err(e)?;
    exponent.mod_add(&ux, &a, &n1, ctx).map_err(e)?;
    shared.mod_exp(&base, &exponent, &n, ctx).map_err(e)?;
    let shared = bytes(&shared)?;
    let client_proof = expand_hash(&[&client_ephemeral[..], server_ephemeral, &shared].concat());
    let expected_server_proof = expand_hash(&[&client_ephemeral[..], &client_proof, &shared].concat());
    Ok(Proofs { client_ephemeral, client_proof, expected_server_proof })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SIGNED: &str = include_str!("srp_test_modulus.txt");
    const SERVER_EPHEMERAL: &str = "l13IQSVFBEV0ZZREuRQ4ZgP6OpGiIfIjbSDYQG3Yp39FkT2B/k3n1ZhwqrAdy+qvPPFq/le0b7UDtayoX4aOTJihoRvifas8Hr3icd9nAHqd0TUBbkZkT6Iy6UpzmirCXQtEhvGQIdOLuwvy+vZWh24G2ahBM75dAqwkP961EJMh67/I5PA5hJdQZjdPT5luCyVa7BS1d9ZdmuR0/VCjUOdJbYjgtIH7BQoZs+KacjhUN8gybu+fsycvTK3eC+9mCN2Y6GdsuCMuR3pFB0RF9eKae7cA6RbJfF1bjm0nNfWLXzgKguKBOeF3GEAsnCgK68q82/pq9etiUDizUlUBcA==";

    #[test]
    fn the_modulus_proton_signed_and_no_other() {
        let m = modulus(SIGNED).unwrap();
        assert_eq!(m.len(), 256);
        let changed = SIGNED.replacen("W2z5", "W2z6", 1);
        assert!(modulus(&changed).is_err(), "a changed modulus");
        let at = SIGNED.find("-----END PGP SIGNATURE-----").unwrap() - 30;
        let mut forged = SIGNED.to_string();
        forged.replace_range(at..at + 1, if &SIGNED[at..at + 1] == "A" { "B" } else { "A" });
        assert!(modulus(&forged).is_err(), "a changed signature");
    }

    /// go-srp's answers for the same input, its client secret 256 bytes of 0x42 (a reader of 0x42s)
    #[test]
    fn the_proofs_are_go_srps() {
        let m = modulus(SIGNED).unwrap();
        let hashed = hash_password(b"abc123", &b64("yKlc5/CvObfoiw==").unwrap(), &m).unwrap();
        assert!(hex(&hashed).starts_with("507c325cbef5f184d85a24d887cfcb3cb4816bb0e07b32f94095d9120cc479ea260f431feb666eeaa36"));
        let p = proofs_with(&[0x42; 256], &hashed, &m, &b64(SERVER_EPHEMERAL).unwrap(), &mut BigNumContext::new().unwrap()).unwrap();
        let enc = |v: &[u8]| base64::engine::general_purpose::STANDARD.encode(v);
        let go = include_str!("srp_test_vectors.txt");
        let want = |name: &str| go.lines().find_map(|l| l.strip_prefix(&format!("{name} "))).unwrap().to_string();
        assert_eq!(hex(&hashed), want("hashed"));
        assert_eq!(enc(&p.client_ephemeral), want("ephemeral"));
        assert_eq!(enc(&p.client_proof), want("proof"));
        assert_eq!(enc(&p.expected_server_proof), want("server"));
        assert!(proofs(4, b"abc123", "yKlc5/CvObfoiw==", SIGNED, SERVER_EPHEMERAL).is_ok(), "with a random secret");
    }

    fn hex(v: &[u8]) -> String {
        v.iter().map(|b| format!("{b:02x}")).collect()
    }
}

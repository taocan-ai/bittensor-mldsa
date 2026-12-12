//! Original Falcon (fn-dsa 0.3.0) for Bittensor Falcon accounts, compiled to WASM.
//!
//! This mirrors the `signing` module of RaoFoundation/subtensor
//! primitives/hashed/src/falcon.rs: the same backend, the same domain-separated
//! SHAKE256 streams for key generation and signing, and the same verification
//! call the runtime makes. Everything else (HKDF, commitments, account ids, the
//! transaction digest, the proof layout) is hashing and lives in TypeScript.
//!
//! No heap and no bindings generator. The host talks to the module through
//! one fixed buffer (`falcon_io`): it writes the inputs at offset 0, calls a
//! function, and reads the outputs back from offset 0.
//!
//! On wasm32 fn-dsa-sign uses its integer-only emulated floating point
//! (`flr_emu`), so signing involves no hardware floating point at all.
#![no_std]

use core::ptr::addr_of_mut;

use fn_dsa_comm::shake::SHAKE256;
use fn_dsa_comm::{
    sign_key_size, signature_size, vrfy_key_size, CryptoRng, RngCore, RngError, DOMAIN_NONE,
    HASH_ID_ORIGINAL_FALCON,
};
use fn_dsa_kgen::{KeyPairGenerator, KeyPairGeneratorStandard};
use fn_dsa_sign::{SigningKey, SigningKeyStandard};
use fn_dsa_vrfy::{VerifyingKey, VerifyingKeyStandard};
use zeroize::Zeroize;

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    // Traps: the host sees a WebAssembly.RuntimeError and no output.
    core::arch::wasm32::unreachable()
}

/// zeroize's default features link `alloc`, so a global allocator must exist, but
/// nothing here allocates. Any allocation attempt fails and traps.
struct NoAlloc;
unsafe impl core::alloc::GlobalAlloc for NoAlloc {
    unsafe fn alloc(&self, _: core::alloc::Layout) -> *mut u8 {
        core::ptr::null_mut()
    }
    unsafe fn dealloc(&self, _: *mut u8, _: core::alloc::Layout) {}
}
#[global_allocator]
static ALLOCATOR: NoAlloc = NoAlloc;

const VERSION: u8 = 2;
const SEED_LEN: usize = 32;
const DIGEST_LEN: usize = 64;
const MAX_PUBLIC_KEY_LEN: usize = vrfy_key_size(10);
const MAX_SIGN_KEY_LEN: usize = sign_key_size(10);
const MAX_SIGNATURE_LEN: usize = signature_size(10);

const IO_LEN: usize = 8192;
static mut IO: [u8; IO_LEN] = [0; IO_LEN];

/// Wire profile to Falcon degree. 6 and 7 are Falcon-512, 8 and 9 are Falcon-1024.
fn logn(profile: u32) -> Option<u32> {
    match profile {
        6 | 7 => Some(9),
        8 | 9 => Some(10),
        _ => None,
    }
}

/// Domain-separated SHAKE256 stream. Its exact construction is a recovery contract:
/// SHAKE256(domain || [VERSION, profile] || seed || binding).
struct Stream(SHAKE256);
impl Stream {
    fn new(domain: &[u8], profile: u8, seed: &[u8; 32], binding: &[u8]) -> Self {
        let mut hash = SHAKE256::new();
        hash.inject(domain);
        hash.inject(&[VERSION, profile]);
        hash.inject(seed);
        hash.inject(binding);
        hash.flip();
        Self(hash)
    }
}
impl CryptoRng for Stream {}
impl RngCore for Stream {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }
    fn next_u64(&mut self) -> u64 {
        let mut b = [0; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.0.extract(dest);
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
        self.fill_bytes(dest);
        Ok(())
    }
}

fn shake256_64(parts: &[&[u8]]) -> [u8; 64] {
    let mut hash = SHAKE256::new();
    for part in parts {
        hash.inject(part);
    }
    hash.flip();
    let mut out = [0; 64];
    hash.extract(&mut out);
    out
}

fn verify_message(logn: u32, public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    if public_key.len() != vrfy_key_size(logn)
        || signature.len() != signature_size(logn)
        || public_key.first() != Some(&(logn as u8))
    {
        return false;
    }
    let Some(key) = VerifyingKeyStandard::decode(public_key) else {
        return false;
    };
    key.verify(signature, &DOMAIN_NONE, &HASH_ID_ORIGINAL_FALCON, message)
}

fn io() -> &'static mut [u8; IO_LEN] {
    // The module is single-threaded and its exports never re-enter.
    unsafe { &mut *addr_of_mut!(IO) }
}

/// Address of the shared input/output buffer.
#[no_mangle]
pub extern "C" fn falcon_io() -> *mut u8 {
    addr_of_mut!(IO) as *mut u8
}

/// Size of the shared input/output buffer.
#[no_mangle]
pub extern "C" fn falcon_io_len() -> u32 {
    IO_LEN as u32
}

/// Overwrite the shared buffer with zeros. The host calls this after reading secrets.
#[no_mangle]
pub extern "C" fn falcon_wipe() {
    io().zeroize();
}

/// in:  seed[32]
/// out: public_key || signing_key
/// Returns the public key length (897 or 1793), or 0 for an unknown profile.
#[no_mangle]
pub extern "C" fn falcon_keygen(profile: u32) -> u32 {
    let Some(logn) = logn(profile) else {
        return 0;
    };
    let io = io();
    let mut seed = [0u8; SEED_LEN];
    seed.copy_from_slice(&io[..SEED_LEN]);
    io.zeroize();
    let (pk_len, sk_len) = (vrfy_key_size(logn), sign_key_size(logn));
    let mut public = [0u8; MAX_PUBLIC_KEY_LEN];
    let mut private = [0u8; MAX_SIGN_KEY_LEN];
    let mut rng = Stream::new(b"bittensor/falcon/v1/keygen", profile as u8, &seed, &[]);
    KeyPairGeneratorStandard::default().keygen(
        logn,
        &mut rng,
        &mut private[..sk_len],
        &mut public[..pk_len],
    );
    io[..pk_len].copy_from_slice(&public[..pk_len]);
    io[pk_len..pk_len + sk_len].copy_from_slice(&private[..sk_len]);
    seed.zeroize();
    private.zeroize();
    pk_len as u32
}

/// in:  seed[32] || digest[64] || randomness[32] || signing_key
/// out: signature
/// Returns the signature length (666 or 1280), or 0 on failure. The signature is
/// verified against the key's own public key before it is returned.
#[no_mangle]
pub extern "C" fn falcon_sign(profile: u32) -> u32 {
    let Some(logn) = logn(profile) else {
        return 0;
    };
    let io = io();
    let (pk_len, sk_len, sig_len) = (
        vrfy_key_size(logn),
        sign_key_size(logn),
        signature_size(logn),
    );
    let mut seed = [0u8; SEED_LEN];
    let mut digest = [0u8; DIGEST_LEN];
    let mut randomness = [0u8; SEED_LEN];
    let mut private = [0u8; MAX_SIGN_KEY_LEN];
    seed.copy_from_slice(&io[..32]);
    digest.copy_from_slice(&io[32..96]);
    randomness.copy_from_slice(&io[96..128]);
    private[..sk_len].copy_from_slice(&io[128..128 + sk_len]);
    io.zeroize();

    let decoded = SigningKeyStandard::decode(&private[..sk_len]);
    private.zeroize();
    let Some(mut key) = decoded else {
        seed.zeroize();
        return 0;
    };
    let mut public = [0u8; MAX_PUBLIC_KEY_LEN];
    key.to_verifying_key(&mut public[..pk_len]);
    // The message and the private seed are mixed in as a defense against
    // accidental reuse of caller entropy.
    let mut binding = shake256_64(&[&seed, &digest, &public[..pk_len]]);
    let mut rng = Stream::new(
        b"bittensor/falcon/v1/signing",
        profile as u8,
        &randomness,
        &binding,
    );
    let mut signature = [0u8; MAX_SIGNATURE_LEN];
    key.sign(
        &mut rng,
        &DOMAIN_NONE,
        &HASH_ID_ORIGINAL_FALCON,
        &digest,
        &mut signature[..sig_len],
    );
    seed.zeroize();
    randomness.zeroize();
    binding.zeroize();
    // Detect signing faults before a client submits an unusable authorization.
    if !verify_message(logn, &public[..pk_len], &digest, &signature[..sig_len]) {
        return 0;
    }
    io[..sig_len].copy_from_slice(&signature[..sig_len]);
    sig_len as u32
}

/// in:  public_key || signature || message[message_len]
/// Returns 1 when the signature is valid, 0 otherwise. This is the same call the
/// runtime makes (fn-dsa-vrfy, original Falcon hash id, no domain context); there
/// the message is always the 64-byte transaction digest.
#[no_mangle]
pub extern "C" fn falcon_verify(profile: u32, message_len: u32) -> u32 {
    let Some(logn) = logn(profile) else {
        return 0;
    };
    let io = io();
    let (pk_len, sig_len) = (vrfy_key_size(logn), signature_size(logn));
    let start = pk_len + sig_len;
    let Some(end) = start.checked_add(message_len as usize) else {
        return 0;
    };
    if end > IO_LEN {
        return 0;
    }
    let (public_key, signature, message) = (&io[..pk_len], &io[pk_len..start], &io[start..end]);
    verify_message(logn, public_key, message, signature) as u32
}

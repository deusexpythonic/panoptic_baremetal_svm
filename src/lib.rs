#![no_std]

//! ABSOLUTE_ZERO_SVM // COMPILATEUR DE TRANSACTION
//! HORODATAGE : 1970-01-01T00:00:00Z
//! ÉTAT : SANS DÉPENDANCE, STATIQUE, IRRÉVERSIBLE

pub struct BufferWriter<'a> {
    pub buf: &'a mut [u8],
    pub pos: usize,
}

impl<'a> BufferWriter<'a> {
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub fn push_u8(&mut self, val: u8) {
        if self.pos < self.buf.len() {
            self.buf[self.pos] = val;
            self.pos += 1;
        }
    }

    pub fn push_bytes(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.push_u8(b);
        }
    }

    /// L'encodage spécifique à Solana pour la longueur des tableaux
    pub fn push_compact_u16(&mut self, mut val: u16) {
        loop {
            let mut elem = (val & 0x7f) as u8;
            val >>= 7;
            if val == 0 {
                self.push_u8(elem);
                break;
            } else {
                elem |= 0x80;
                self.push_u8(elem);
            }
        }
    }

    pub fn push_u64_le(&mut self, val: u64) {
        self.push_bytes(&val.to_le_bytes());
    }
}

/// Structure d'une transaction de transfert basique (System Program)
/// Épurée de toute abstraction orientée objet.
pub fn forge_transfer_message(
    writer: &mut BufferWriter,
    sender_pubkey: &[u8; 32],
    receiver_pubkey: &[u8; 32],
    system_program_id: &[u8; 32],
    recent_blockhash: &[u8; 32],
    lamports: u64,
) {

    // 1. HEADER DU MESSAGE (1 signataire, 0 compte signé en lecture seul, 1 compte non-signé en
    //    lecture seul)
    writer.push_u8(1); // num_required_signatures
    writer.push_u8(0); // num_readonly_signed_accounts
    writer.push_u8(1); // num_readonly_unsigned_accounts (System Program)

    // 2. COMPTES (Compact-u16 length + les 3 clés publiques)
    writer.push_compact_u16(3);
    writer.push_bytes(sender_pubkey);
    writer.push_bytes(receiver_pubkey);
    writer.push_bytes(system_program_id);

    // 3. BLOCKHASH / NONCE LOCAL (32 octets)
    writer.push_bytes(recent_blockhash);

    // 4. INSTRUCTIONS (Compact-u16 length + array)
    writer.push_compact_u16(1); // 1 seul instruction

    // 4a. Idex du programme (System Program est le 3ème compte, donc index 2)
    writer.push_u8(2);

    // 4b. Comptes impliqués dans l'instruction (Sender=0, Receiver=1)
    writer.push_compact_u16(2);
    writer.push_u8(0);
    writer.push_u8(1);

    // 4c. Données de l'instruction (Transfert = index 2 encodé sur 32 bits, puis 64 bits pour le
    // montant) Longueur des données : 4 octets (index) + 8 octets (lamports) = 12 octets
    writer.push_compact_u16(12);
    writer.push_bytes(&[2, 0, 0, 0]);
    writer.push_u64_le(lamports);
}

/// Enveloppe la transaction finale dans la signature
pub fn assemble_final_transaction(
    writer: &mut BufferWriter,
    signature: &[u8; 64],
    message_bytes: &[u8],
) {
    writer.push_compact_u16(1); // 1 signature
    writer.push_bytes(signature);
    writer.push_bytes(message_bytes);
}

use panoptic_abi::{scrub_bytes, BaremetalHandler, PanopticError, Pubkey32, SvmEnvelope};

const SYSTEM_PROGRAM_ID: [u8; 32] = [0u8; 32];
const TRANSFER_MSG_LEN: usize = 150;
const MAX_TX_LEN: usize = 1 + 64 + 256;

/// Gestionnaire SVM bare-metal raccorde a `panoptic_abi::BaremetalHandler`.
#[derive(Copy, Clone, Debug)]
pub struct BaremetalSvmHandler {
    pub sender_pubkey: Pubkey32,
}

impl BaremetalSvmHandler {
    pub const fn new(sender_pubkey: Pubkey32) -> Self {
        Self { sender_pubkey }
    }
}

impl BaremetalHandler for BaremetalSvmHandler {
    fn process_envelope(&self, envelope: &SvmEnvelope) -> Result<(), PanopticError> {
        if envelope.version != 1 || envelope.reserved != [0u8; 4] {
            return Err(PanopticError::InvalidAlignement);
        }

        let len = usize::from(envelope.payload_len);
        if len == 0 || len > envelope.payload.len() {
            return Err(PanopticError::BufferTooSmall);
        }

        if envelope.signature.0 == [0u8; 64] {
            return Err(PanopticError::InvalidSignature);
        }

        if envelope.stealth.stealth_pubkey.0 == [0u8; 32]
            || envelope.stealth.ephemeral_pubkey.0 == [0u8; 32]
        {
            return Err(PanopticError::StealthTagMismatch);
        }

        if envelope.durable_nonce == [0u8; 32] {
            return Err(PanopticError::EntropyDepleted);
        }

        let mut tx_buf = [0u8; MAX_TX_LEN];
        let mut tx_writer = BufferWriter::new(&mut tx_buf);

        if len == 8 {
            let mut lamports_bytes = [0u8; 8];
            lamports_bytes.copy_from_slice(&envelope.payload[..8]);
            let lamports = u64::from_le_bytes(lamports_bytes);

            let mut msg_buf = [0u8; TRANSFER_MSG_LEN];
            let mut msg_writer = BufferWriter::new(&mut msg_buf);
            forge_transfer_message(
                &mut msg_writer,
                &self.sender_pubkey.0,
                &envelope.stealth.stealth_pubkey.0,
                &SYSTEM_PROGRAM_ID,
                &envelope.durable_nonce,
                lamports,
            );
            let msg_len = msg_writer.pos;
            assemble_final_transaction(&mut tx_writer, &envelope.signature.0, &msg_buf[..msg_len]);
            scrub_bytes(&mut msg_buf);
            if tx_writer.pos != 1 + 64 + TRANSFER_MSG_LEN {
                scrub_bytes(&mut tx_buf);
                return Err(PanopticError::BufferTooSmall);
            }
        } else {
            assemble_final_transaction(
                &mut tx_writer,
                &envelope.signature.0,
                &envelope.payload[..len],
            );
            if tx_writer.pos != 1 + 64 + len {
                scrub_bytes(&mut tx_buf);
                return Err(PanopticError::BufferTooSmall);
            }
        }

        scrub_bytes(&mut tx_buf);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use panoptic_abi::{Signature64, StealthMeta};

    fn valid_envelope() -> SvmEnvelope {
        let mut env = SvmEnvelope::zeroed();
        env.durable_nonce = [0xAAu8; 32];
        env.stealth = StealthMeta {
            ephemeral_pubkey: Pubkey32([0x11u8; 32]),
            stealth_pubkey: Pubkey32([0x22u8; 32]),
            view_tag: 0x42,
            reserved: [0u8; 7],
        };
        env.signature = Signature64([0x33u8; 64]);
        env.payload_len = 8;
        env.payload[..8].copy_from_slice(&1_000_000u64.to_le_bytes());
        env
    }

    #[test]
    fn baremetal_handler_accepts_transfer_and_raw_payloads() {
        let handler = BaremetalSvmHandler::new(Pubkey32([0x99u8; 32]));
        let mut env = valid_envelope();
        assert!(handler.process_envelope(&env).is_ok());

        env.payload_len = 32;
        env.payload[..32].fill(0x55);
        assert!(handler.process_envelope(&env).is_ok());
    }

    #[test]
    fn baremetal_handler_rejects_invalid_envelope() {
        let handler = BaremetalSvmHandler::new(Pubkey32::zeroed());

        let mut bad_ver = valid_envelope();
        bad_ver.version = 2;
        assert_eq!(
            handler.process_envelope(&bad_ver),
            Err(PanopticError::InvalidAlignement)
        );

        let mut bad_len = valid_envelope();
        bad_len.payload_len = 0;
        assert_eq!(
            handler.process_envelope(&bad_len),
            Err(PanopticError::BufferTooSmall)
        );

        let mut bad_sig = valid_envelope();
        bad_sig.signature = Signature64::zeroed();
        assert_eq!(
            handler.process_envelope(&bad_sig),
            Err(PanopticError::InvalidSignature)
        );

        let mut bad_stealth = valid_envelope();
        bad_stealth.stealth.ephemeral_pubkey = Pubkey32::zeroed();
        assert_eq!(
            handler.process_envelope(&bad_stealth),
            Err(PanopticError::StealthTagMismatch)
        );

        let mut bad_nonce = valid_envelope();
        bad_nonce.durable_nonce = [0u8; 32];
        assert_eq!(
            handler.process_envelope(&bad_nonce),
            Err(PanopticError::EntropyDepleted)
        );
    }
}

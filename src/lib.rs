#![no_std]

/// ABSOLUTE_ZERO_SVM // COMPILATEUR DE TRANSACTION
/// HORODATAGE : 1970-01-01T00:00:00Z
/// ÉTAT : SANS DÉPENDANCE, STATIQUE, IRRÉVERSIBLE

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
pub fn forge_transfert_message(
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

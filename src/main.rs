use panoptic_stealth_routing::{SecretKey, StealthMetaAddress, PublicKey};
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
use std::io::{self, Write};

fn main() {
    // =================================================================
    // 1. INITIALISATION DE L'OMBRE (GÉNÉRATION DKSAP)
    // =================================================================

    // Clés factices du destinataire (Visionage = 1, Dépense = 2)
    // Dans le monde réel, ces métadonnées sont connues de l'expéditeur
    let view_scalar = Scalar::from_bytes_mod_order([1u8; 32]);
    let spend_scalar = Scalar::from_bytes_mod_order([2u8; 32]);

    let meta_address = StealthMetaAddress {
        view_pubkey: PublicKey(view_scalar * ED25519_BASEPOINT_POINT),
        spend_pubkey: PublicKey(spend_scalar * ED25519_BASEPOINT_POINT),
    };

    // Entropie de l<envoyeur (Secret éphémère r = 7)
    let ephemeral_privkey = SecretKey(Scalar::from_bytes_mod_order([7u8; 32]));

    // Génération de l'adresse furtive finale (P)
    let stealth_address = meta_address.generate_stealth_address(&ephemeral_privkey);

    // Compression du point elliptique en un tableau pur de 32 octets
    let stealth_pubkey_bytes = stealth_address.0.compress().to_bytes();

    // =================================================================
    // 2. LA FORGE (Assemblage de la Transaction SVM)
    // =================================================================

    // Ici nous construisons le flux binaire de la transaction.
    // l'adresse furtive devient la destination finale, parfaitement intraçable.
    let mut svm_payload = Vec::new();

    // En-tête de la transaction
    svm_payload.extend_from_slice(b"PANOPTIC_TX_START::");

    // Injection de la clé publique furtive (la destination)
    svm_payload.extend_from_slice(&stealth_pubkey_bytes);

    // Scellement
    svm_payload.extend_from_slice(b"::NO_TELEMETRY_END");

    // ================================================================
    // 3. PROPULSION VERS LE PONT OPTIQUE Stdout)
    // ================================================================

    // Écriture brute dans la sortie standard pour alimenter le pipe UNIX (|)
    io::stdout().write_all(&svm_payload).expect("Échec de l'écriture vers le pont Optique");
}

import sys
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

ARQ_CHAVE_PUBLICA = "chave_publica.pem"


def verificar_arquivo(arquivo: str, assinatura: str) -> None:

    doc = Path(arquivo)

    if not doc.is_file():
        sys.exit(f"Arquivo {arquivo} não encontrado.")

    arq_assinatura = Path(assinatura)

    if not arq_assinatura.is_file():
        sys.exit(f"Arquivo {assinatura} não encontrado.")

    if not Path(ARQ_CHAVE_PUBLICA).is_file():
        sys.exit("Chave pública não encontrada.")

    chave_publica = serialization.load_pem_public_key(
        Path(ARQ_CHAVE_PUBLICA).read_bytes()
    )

    documento_bytes = doc.read_bytes()
    assinatura_bytes = arq_assinatura.read_bytes()

    try:
        chave_publica.verify(
            assinatura_bytes,
            documento_bytes,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )

        print(f"Assinatura Válida para {arquivo}")

    except InvalidSignature:
        print(f"Assinatura Inválida para {arquivo}")
        print("O documento pode ter sido adulterado ou a assinatura não corresponde à chave pública.")
        sys.exit(1)
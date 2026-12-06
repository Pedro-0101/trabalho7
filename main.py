import sys
from pathlib import Path
from verificar import verificar_arquivo
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

ARQ_CHAVE_PRIVADA = "chave_privada.pem"
ARQ_CHAVE_PUBLICA = "chave_publica.pem"


def gerar_chaves() -> None:
    chave_privada = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )

    priv_bytes = chave_privada.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )

    Path(ARQ_CHAVE_PRIVADA).write_bytes(priv_bytes)

    pub_bytes = chave_privada.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    Path(ARQ_CHAVE_PUBLICA).write_bytes(pub_bytes)

    print("Chaves pública e privada criadas com sucesso")
    print(f"Chave privada: {ARQ_CHAVE_PRIVADA}")
    print(f"Chave pública: {ARQ_CHAVE_PUBLICA}")


def assinar_arquivo(arquivo: str, assinatura: str) -> None:
    doc = Path(arquivo)

    if not doc.exists():
        sys.exit(f"Arquivo {arquivo} não encontrado.")

    if not Path(ARQ_CHAVE_PRIVADA).exists():
        sys.exit(
            f"Arquivo {ARQ_CHAVE_PRIVADA} não encontrado. "
            "Rode 'gerar-chaves' antes."
        )

    chave_privada = serialization.load_pem_private_key(
        Path(ARQ_CHAVE_PRIVADA).read_bytes(),
        password=None,
    )

    assinatura_bytes = chave_privada.sign(
        doc.read_bytes(),
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )

    Path(assinatura).write_bytes(assinatura_bytes)

    print(f"Assinatura gerada com sucesso para {arquivo}: {assinatura}")


def uso() -> None:
    print("Uso:")
    print("  python main.py gerar-chaves")
    print("  python main.py assinar <arquivo> <assinatura>")
    print("  python main.py verificar <arquivo> <assinatura>")
    sys.exit(1)


def main() -> None:
    if len(sys.argv) < 2:
        uso()

    comando = sys.argv[1]

    if comando == "gerar-chaves" and len(sys.argv) == 2:
        gerar_chaves()

    elif comando == "assinar" and len(sys.argv) == 4:
        assinar_arquivo(sys.argv[2], sys.argv[3])

    elif comando == "verificar" and len(sys.argv) == 4:
        verificar_arquivo(sys.argv[2], sys.argv[3])

    else:
        uso()


if __name__ == "__main__":
    main()
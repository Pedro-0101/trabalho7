Integrantes:
Pedro Paulino Pinto
Victoria Benfica

Instalação
pip install -r requirements.txt

comando para gerar chaves:
"python main.py gerar-chaves"

comando para assinar documentos:
"python main.py assinar documento.txt assinatura.sig"

comando para verificar assinatura?
"python main.py verificar documento.txt assinatura.sig"

observacao:
A verificação (fora do escopo desta parte) deve usar a chave pública com RSA-PSS + SHA-256
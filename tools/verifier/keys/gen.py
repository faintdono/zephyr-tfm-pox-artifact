from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend

# Your byte array as hex
hex_bytes = bytes.fromhex('A9B454B26D6F90A4EA31193564CBA91FEC6F9A002A7DC0504B92A1937134585F')

# Create EC private key
private_key = ec.derive_private_key(int.from_bytes(hex_bytes, byteorder='big'), ec.SECP256R1(), default_backend())

# Export private key to PEM format
pem = private_key.private_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PrivateFormat.PKCS8,
    encryption_algorithm=serialization.NoEncryption()
)

# Save the PEM private key to a file
with open("private_key.pem", "wb") as pem_file:
    pem_file.write(pem)

print("PEM private key saved to 'private_key.pem'.")


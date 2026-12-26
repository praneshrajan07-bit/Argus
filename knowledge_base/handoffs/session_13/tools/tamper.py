import zipfile,sys,subprocess,pathlib,json
A=pathlib.Path(sys.argv[1]); P=A/'pilot'; argus=str(A/'.venv/Scripts/argus.exe')
def rewrite(name,edit):
    out=P/f'tamper_{name}.zip'
    with zipfile.ZipFile(P/'case_sealed.zip') as z, zipfile.ZipFile(out,'w') as o:
        for i in z.infolist():
            b=z.read(i); o.writestr(i,edit(i.filename,b))
    r=subprocess.run([argus,'verify',str(out),'--compiler-pub',str(P/'compiler.pub.pem'),'--reviewer-pub',str(P/'mlro.pub.pem'),'--intake-pub',str(P/'compiler.pub.pem'),'--require-approval','--format','text'],capture_output=True,text=True)
    print(name,'rc',r.returncode,(r.stdout+r.stderr).strip()[:170].replace('\n',' '))
with zipfile.ZipFile(P/'case_sealed.zip') as z: print([ (i.filename,i.file_size) for i in z.infolist()])
rewrite('unchanged',lambda n,b:b)
rewrite('amount',lambda n,b:b.replace(b'9500',b'9400'))
rewrite('name',lambda n,b:b.replace(b'Apex Trading',b'Apex Tradinh'))
rewrite('approval',lambda n,b:b.replace(b'APPROVED',b'APPROVEE') if 'approv' in n else b)

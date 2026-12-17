"""Exact empty/nonempty module-certificate pruning regression (no kernel build)."""
import pathlib,subprocess,tempfile,unittest
class KernelInstall(unittest.TestCase):
 def test_empty_and_nonempty_certificate_prune(self):
  source=pathlib.Path(__file__).resolve().parents[2]/'packages/runtime.nix'
  text=source.read_text()
  self.assertIn("xargs -r -d",text)
  for modules in ([],['kernel/a.ko','kernel/b.ko']):
   with tempfile.TemporaryDirectory() as tmp:
    root=pathlib.Path(tmp);(root/'modules.order').write_text(''.join(x+'\n' for x in modules))
    for i,name in enumerate(modules):
     p=root/(name+'.cer');p.parent.mkdir(exist_ok=True);p.write_bytes(bytes([65+i]))
    script="sed 's/$/\\.cer/' modules.order | xargs -r -d'\\n' cat > modules.cer\nsed 's/$/\\.cer/' modules.order | xargs -r -d'\\n' rm"
    subprocess.run(['bash','-euo','pipefail','-c',script],cwd=root,check=True)
    self.assertEqual((root/'modules.cer').read_bytes(),b'AB' if modules else b'')
    self.assertEqual(list(root.glob('kernel/*.cer')),[])

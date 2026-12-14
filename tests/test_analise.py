"""Testes unitarios da classificacao direto/indireto e das politicas P1-P3.

Usam apenas achados sinteticos (nenhum arquivo de data/raw e lido) e a
biblioteca padrao (unittest). Execucao:

    python3 -m unittest discover -s tests -v
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

import analise_artigo as a  # noqa: E402


def f(tool="Semgrep", layer="APP", cwes=None, cvss=None, granularity=None,
      target=None, identifier=None, stage="commit"):
    extra = {"granularity": granularity} if granularity else {}
    return a.Finding(tool=tool, layer=layer, stage_hint=stage,
                     cwes=cwes or [], cvss=cvss, target=target,
                     identifier=identifier, extra=extra)


class TestClassify(unittest.TestCase):
    def test_mesmo_cwe_mesma_camada_e_direta(self):
        sast = f(tool="Semgrep", layer="APP", cwes=["CWE-89"])
        self.assertEqual(a.classify(sast, "SQL Injection", a.DVWA["SQL Injection"]), "direta")

    def test_mesmo_cwe_camada_diferente_e_indireta(self):
        cve = f(tool="Trivy Container", layer="INFRA", cwes=["CWE-89"],
                granularity="individual_app_match")
        self.assertEqual(a.classify(cve, "SQL Injection", a.DVWA["SQL Injection"]), "indireta")

    def test_cwe_diferente_nao_casa(self):
        sast = f(cwes=["CWE-79"])
        self.assertIsNone(a.classify(sast, "SQL Injection", a.DVWA["SQL Injection"]))

    def test_fora_do_escopo_nao_casa(self):
        sast = f(cwes=["CWE-434"])
        self.assertIsNone(a.classify(sast, "File Upload", a.DVWA["File Upload"]))

    def test_agregado_eosl_e_direto_de_outdated_os(self):
        agg = f(tool="Trivy Container", layer="INFRA", cwes=["CWE-1104"],
                granularity="aggregate_eosl")
        self.assertEqual(a.classify(agg, "Outdated OS", a.DVWA["Outdated OS"]), "direta")
        self.assertIsNone(a.classify(agg, "Outdated Packages", a.DVWA["Outdated Packages"]))

    def test_agregado_fixable_e_direto_de_outdated_packages(self):
        agg = f(tool="Trivy Container", layer="INFRA", cwes=["CWE-1104"],
                granularity="aggregate_fixable")
        self.assertEqual(a.classify(agg, "Outdated Packages", a.DVWA["Outdated Packages"]), "direta")

    def test_agregado_outros_nao_casa_com_nada(self):
        agg = f(tool="Trivy Container", layer="INFRA", granularity="aggregate_other")
        self.assertEqual(a.finding_class_overall(agg), "n_a")

    def test_checkov_direto_para_mysql_exposto(self):
        ck = f(tool="Checkov", layer="INFRA", identifier="CKV_K8S_29")
        self.assertEqual(a.classify(ck, "Exposed MySQL", a.DVWA["Exposed MySQL"]), "direta")

    def test_classe_geral_prioriza_direta(self):
        # CWE-89 na camada APP: direta de SQLi, mesmo que outro par fosse indireto
        sast = f(cwes=["CWE-89", "CWE-79"])
        self.assertEqual(a.finding_class_overall(sast), "direta")

    def test_classe_geral_indireta(self):
        cve = f(tool="Trivy Container", layer="INFRA", cwes=["CWE-79"],
                granularity="individual_app_match")
        self.assertEqual(a.finding_class_overall(cve), "indireta")


class TestPoliticas(unittest.TestCase):
    def setUp(self):
        self.direto_critico = f(cwes=["CWE-89"], cvss=9.8)
        self.direto_alto = f(cwes=["CWE-89"], cvss=7.5)
        self.direto_medio = f(cwes=["CWE-89"], cvss=5.0)
        self.indireto_critico = f(tool="Trivy Container", layer="INFRA", cwes=["CWE-89"],
                                  cvss=9.8, granularity="individual_app_match")
        self.sem_cvss = f(cwes=["CWE-89"], cvss=None)

    def test_p1_bloqueia_apenas_criticos(self):
        self.assertTrue(a.apply_policy("P1", self.direto_critico))
        self.assertFalse(a.apply_policy("P1", self.direto_alto))

    def test_p2_bloqueia_altos_e_criticos(self):
        self.assertTrue(a.apply_policy("P2", self.direto_alto))
        self.assertTrue(a.apply_policy("P2", self.indireto_critico))
        self.assertFalse(a.apply_policy("P2", self.direto_medio))

    def test_p3_nao_bloqueia_indiretos(self):
        self.assertFalse(a.apply_policy("P3", self.indireto_critico))
        self.assertTrue(a.apply_policy("P3", self.direto_alto))

    def test_limiares_sao_inclusivos(self):
        self.assertTrue(a.apply_policy("P1", f(cwes=["CWE-89"], cvss=9.0)))
        self.assertTrue(a.apply_policy("P2", f(cwes=["CWE-89"], cvss=7.0)))

    def test_sem_cvss_nao_bloqueia(self):
        for p in ("P1", "P2", "P3"):
            self.assertFalse(a.apply_policy(p, self.sem_cvss))

    def test_politica_invalida(self):
        with self.assertRaises(ValueError):
            a.apply_policy("P9", self.direto_alto)


if __name__ == "__main__":
    unittest.main()

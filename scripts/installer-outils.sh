#!/usr/bin/env bash
# Installe les outils de la chaîne à une version fixée, après vérification de leur empreinte SHA-256.
# Un binaire remplacé sur la page de release (M6) fait échouer le job au lieu de s'exécuter.
# Usage : scripts/installer-outils.sh trivy gitleaks conftest
set -euo pipefail

declare -A URL=(
  [trivy]="https://github.com/aquasecurity/trivy/releases/download/v0.69.3/trivy_0.69.3_Linux-64bit.tar.gz"
  [gitleaks]="https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz"
  [conftest]="https://github.com/open-policy-agent/conftest/releases/download/v0.56.0/conftest_0.56.0_Linux_x86_64.tar.gz"
)
declare -A SHA256=(
  [trivy]="1816b632dfe529869c740c0913e36bd1629cb7688bd5634f4a858c1d57c88b75"
  [gitleaks]="551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb"
  [conftest]="620f41640d63bbde1646a108ce2816ba54c980466ceebb7e754dda2d508e8cd5"
)

tmp=$(mktemp -d)
for outil in "$@"; do
  curl -sSfL "${URL[$outil]}" -o "$tmp/$outil.tar.gz"
  echo "${SHA256[$outil]}  $tmp/$outil.tar.gz" | sha256sum --check --quiet
  tar -xzf "$tmp/$outil.tar.gz" -C "$tmp" "$outil"
  sudo install -m 0755 "$tmp/$outil" /usr/local/bin/"$outil"
  echo "$outil installé : $("$outil" --version 2>&1 | head -1)"
done
rm -rf "$tmp"

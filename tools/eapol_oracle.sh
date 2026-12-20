#!/usr/bin/env bash
# Regenere l'oracle tshark de tests/eapol_golden.rs.
#
# Une ligne par trame EAPOL (tshark `eapol`) des captures passees en
# argument ; par defaut celles du corpus qui en portent sur Ethernet : les
# deux captures de protocols/eapol/ et, lue en place,
# The-Ultimate-PCAP.pcapng (EAPOL-MKA sous etiquette VLAN).
#
# Usage : tools/eapol_oracle.sh [capture...] > tests/data/eapol_tshark_oracle.tsv
# Colonnes (tabulation) : capture (chemin sous pcaps_exemple/protocols/),
# trame, version, type de paquet et longueur du corps EAPOL, puis, pour un
# EAPOL-EAP, code, identifiant, longueur et type de methode EAP ; `-` pour
# un champ absent.
#
# `-E occurrence=f` : un paquet EAP qui porte du TLS reassemble ne doit
# donner que son propre en-tete. Profil Wireshark vide : un Decode As ou une
# preference du poste qui regenere l'oracle ne doit rien changer.
set -euo pipefail

root="pcaps_exemple/protocols"
if [ "$#" -eq 0 ]; then
    set -- "$root/eapol/eapol-mka.pcap" "$root/eapol/wireshark_15982_eap-tls-frag.pcap" \
        pcaps_exemple/The-Ultimate-PCAP.pcapng
fi
profile="$(mktemp -d)"
trap 'rm -rf "$profile"' EXIT
export WIRESHARK_CONFIG_DIR="$profile"

echo "# Genere par tools/eapol_oracle.sh avec $(tshark --version | head -1) : une trame EAPOL par ligne."
echo "# Colonnes : capture, trame, version, type et longueur du corps EAPOL, code, identifiant, longueur"
echo "# et type de methode EAP."
for capture in "$@"; do
    case "$capture" in
        "$root"/*) name="${capture#"$root/"}" ;;
        pcaps_exemple/*) name="../${capture#pcaps_exemple/}" ;;
        *) name="$capture" ;;
    esac
    tshark -r "$capture" -Y "eapol" -T fields -E separator='|' -E occurrence=f \
        -e frame.number -e eapol.version -e eapol.type -e eapol.len \
        -e eap.code -e eap.id -e eap.len -e eap.type |
        LC_ALL=C awk -F'|' -v OFS='\t' -v capture="$name" '
            {
                for (i = 2; i <= 8; i++) if ($i == "") $i = "-"
                print capture, $1, $2, $3, $4, $5, $6, $7, $8
            }'
done

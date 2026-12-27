#!/usr/bin/env bash
# Regenere l'oracle tshark de tests/vrrp_golden.rs.
#
# Une ligne par annonce VRRP (tshark `vrrp`) des captures passees en
# argument ; par defaut celles du corpus qui en portent :
# protocols/vrrp/tcpdump_vrrp.pcap et, lue en place,
# The-Ultimate-PCAP.pcapng.
#
# Usage : tools/vrrp_oracle.sh [capture...] > tests/data/vrrp_tshark_oracle.tsv
# Colonnes (tabulation) : capture (chemin sous pcaps_exemple/protocols/),
# trame, version, VRID, priorite, nombre d'adresses, type
# d'authentification, intervalle (en secondes en version 2, en
# centisecondes en version 3), somme de controle, adresses separees par des
# virgules, mot de passe, empreinte MD5 de Cisco ; `-` pour un champ absent.
#
# tshark 4.2 rend l'intervalle de la version 3 en centisecondes, comme sur
# le fil. Profil Wireshark vide : une preference du poste qui regenere
# l'oracle ne doit rien changer.
set -euo pipefail

root="pcaps_exemple/protocols"
if [ "$#" -eq 0 ]; then
    set -- "$root/vrrp/tcpdump_vrrp.pcap" pcaps_exemple/The-Ultimate-PCAP.pcapng
fi
profile="$(mktemp -d)"
trap 'rm -rf "$profile"' EXIT
export WIRESHARK_CONFIG_DIR="$profile"

echo "# Genere par tools/vrrp_oracle.sh avec $(tshark --version 2>/dev/null | head -1) : une annonce VRRP par ligne."
echo "# Colonnes : capture, trame, version, VRID, priorite, nombre d'adresses, type d'authentification,"
echo "# intervalle, somme de controle, adresses, mot de passe, MD5."
for capture in "$@"; do
    case "$capture" in
        "$root"/*) name="${capture#"$root/"}" ;;
        pcaps_exemple/*) name="../${capture#pcaps_exemple/}" ;;
        *) name="$capture" ;;
    esac
    tshark -r "$capture" -Y "vrrp" -T fields -E separator='|' \
        -e frame.number -e vrrp.version -e vrrp.virt_rtr_id -e vrrp.prio \
        -e vrrp.addr_count -e vrrp.auth_type -e vrrp.adver_int \
        -e vrrp.short_adver_int -e vrrp.checksum -e vrrp.ip_addr \
        -e vrrp.ipv6_addr -e vrrp.auth_string -e vrrp.md5_auth_data |
        LC_ALL=C awk -F'|' -v OFS='\t' -v capture="$name" '
            {
                for (i = 2; i <= 13; i++) if ($i == "") $i = "-"
                interval = ($7 != "-") ? $7 : $8
                addresses = ($10 != "-") ? $10 : $11
                print capture, $1, $2, $3, $4, $5, $6, interval, $9, addresses, $12, $13
            }'
done

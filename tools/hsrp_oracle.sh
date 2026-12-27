#!/usr/bin/env bash
# Regenere l'oracle tshark de tests/hsrp_golden.rs.
#
# Une ligne par message HSRP (tshark `hsrp`) des captures passees en
# argument ; par defaut celles du corpus qui en portent :
# protocols/hsrp/tcpdump_HSRP_coup.pcap et, lue en place,
# The-Ultimate-PCAP.pcapng.
#
# Usage : tools/hsrp_oracle.sh [capture...] > tests/data/hsrp_tshark_oracle.tsv
# Colonnes (tabulation) : capture (chemin sous pcaps_exemple/protocols/),
# trame, code, etat (valeur sur le fil), groupe, priorite, intervalle et
# validite (secondes en version 1, millisecondes en version 2), adresse
# virtuelle, mot de passe, empreinte MD5, groupes actifs, groupes passifs ;
# `-` pour un champ absent.
#
# Profil Wireshark vide : une preference du poste qui regenere l'oracle ne
# doit rien changer.
set -euo pipefail

root="pcaps_exemple/protocols"
if [ "$#" -eq 0 ]; then
    set -- "$root/hsrp/tcpdump_HSRP_coup.pcap" pcaps_exemple/The-Ultimate-PCAP.pcapng
fi
profile="$(mktemp -d)"
trap 'rm -rf "$profile"' EXIT
export WIRESHARK_CONFIG_DIR="$profile"

echo "# Genere par tools/hsrp_oracle.sh avec $(tshark --version 2>/dev/null | head -1) : un message HSRP par ligne."
echo "# Colonnes : capture, trame, code, etat, groupe, priorite, intervalle, validite, adresse virtuelle,"
echo "# mot de passe, empreinte MD5, groupes actifs, groupes passifs."
for capture in "$@"; do
    case "$capture" in
        "$root"/*) name="${capture#"$root/"}" ;;
        pcaps_exemple/*) name="../${capture#pcaps_exemple/}" ;;
        *) name="$capture" ;;
    esac
    tshark -r "$capture" -Y "hsrp" -T fields -E separator='|' \
        -e frame.number \
        -e hsrp.opcode -e hsrp2.opcode \
        -e hsrp.state -e hsrp.adv.state -e hsrp2.state \
        -e hsrp.group -e hsrp2.group \
        -e hsrp.priority -e hsrp2.priority \
        -e hsrp.hellotime -e hsrp2.hellotime \
        -e hsrp.holdtime -e hsrp2.holdtime \
        -e hsrp.virt_ip -e hsrp2.virt_ip -e hsrp2.virt_ip_v6 \
        -e hsrp.auth_data -e hsrp2.auth_data \
        -e hsrp2.md5_auth_data \
        -e hsrp.adv.activegrp -e hsrp2.active_groups \
        -e hsrp.adv.passivegrp -e hsrp2.passive_groups |
        LC_ALL=C awk -F'|' -v OFS='\t' -v capture="$name" '
            # Un message porte les champs de sa version, ou aucun.
            function one(value) { return value == "" ? "-" : value }
            {
                print capture, $1, one($2 $3), one($4 $5 $6), one($7 $8), \
                    one($9 $10), one($11 $12), one($13 $14), one($15 $16 $17), \
                    one($18 $19), one($20), one($21 $22), one($23 $24)
            }'
done

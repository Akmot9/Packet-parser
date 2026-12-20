// SPIKE JETABLE (#364 / #105) : mesure ce qu'un suivi de conversation
// gagnerait sur un corpus. Ne fait pas partie de l'API ni de la livraison.
//
// Usage : cargo run --release --example flow_spike -- <pcap|dossier>...
use packet_parser::{LinkType, parse};
use pcap_file::pcap::PcapReader;
use pcap_file::pcapng::{Block, PcapNgReader};
use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

/// Premier mot d'un Section Header Block, qui identifie un pcapng.
const PCAPNG_SHB_MAGIC: u32 = 0x0A0D_0D0A;

fn collect_pcaps(path: &Path, out: &mut Vec<PathBuf>) {
    if path.is_dir() {
        let mut entries: Vec<_> = match std::fs::read_dir(path) {
            Ok(rd) => rd.flatten().map(|e| e.path()).collect(),
            Err(_) => return,
        };
        entries.sort();
        for entry in entries {
            collect_pcaps(&entry, out);
        }
    } else if matches!(
        path.extension().and_then(|e| e.to_str()),
        Some("pcap") | Some("pcapng") | Some("cap")
    ) {
        out.push(path.to_path_buf());
    }
}

/// Issue de la lecture d'un fichier.
///
/// `truncated_by` est le point clé : une lecture qui s'arrête sur une erreur
/// n'est pas une lecture complète, et l'ancienne boucle `while let Ok(..)`
/// confondait les deux. Un fichier partiellement lu doit le dire.
#[derive(Default)]
struct ReadOutcome {
    frames: usize,
    truncated_by: Option<String>,
    /// Blocs de paquet dont l'interface n'est decrite par aucun IDB de la
    /// section : ils ne peuvent pas etre lus, et ils se comptent (#383).
    unknown_interface: usize,
}

/// Applique `on_packet` à chaque paquet du fichier, avec le `LinkType` de
/// l'interface dont il provient.
fn for_each_packet(
    path: &Path,
    on_packet: &mut impl FnMut(LinkType, &[u8]),
) -> std::io::Result<ReadOutcome> {
    let mut file = BufReader::new(File::open(path)?);

    let mut magic = [0u8; 4];
    file.read_exact(&mut magic)?;
    file.seek(SeekFrom::Start(0))?;

    // Le SHB est le seul bloc dont le type est fixe et connu d'avance ; tout
    // le reste (pcap classique, quel que soit son boutisme ou sa resolution
    // temporelle) est delegue a PcapReader, qui lit son propre en-tete.
    if u32::from_be_bytes(magic) == PCAPNG_SHB_MAGIC {
        Ok(read_pcapng(file, on_packet))
    } else {
        Ok(read_pcap(file, on_packet))
    }
}

fn read_pcapng(
    reader: BufReader<File>,
    on_packet: &mut impl FnMut(LinkType, &[u8]),
) -> ReadOutcome {
    let mut outcome = ReadOutcome::default();

    let mut reader = match PcapNgReader::new(reader) {
        Ok(r) => r,
        Err(e) => {
            outcome.truncated_by = Some(format!("en-tete pcapng illisible ({e})"));
            return outcome;
        }
    };

    // LINKTYPE par interface, indexe par `interface_id`. Une nouvelle section
    // remet la numerotation a zero (RFC pcapng §4.2).
    let mut linktypes: Vec<LinkType> = Vec::new();

    // `next_block` rend `None` en fin de fichier et `Some(Err)` sur erreur de
    // lecture : ce sont deux choses differentes. Sur erreur, on s'arrete — le
    // parseur sous-jacent ne consomme pas les octets fautifs, donc reessayer
    // bouclerait — mais on le signale au lieu de faire passer une lecture
    // amputee pour une lecture complete.
    while let Some(block) = reader.next_block() {
        let block = match block {
            Ok(block) => block,
            Err(e) => {
                outcome.truncated_by = Some(format!(
                    "bloc illisible apres {} trames ({e})",
                    outcome.frames
                ));
                break;
            }
        };

        match block {
            Block::SectionHeader(_) => linktypes.clear(),
            Block::InterfaceDescription(idb) => {
                linktypes.push(LinkType::from(u32::from(idb.linktype)));
            }
            Block::EnhancedPacket(epb) => match linktypes.get(epb.interface_id as usize) {
                Some(&link_type) => {
                    outcome.frames += 1;
                    on_packet(link_type, &epb.data);
                }
                None => outcome.unknown_interface += 1,
            },
            // Bloc obsolete (pcapng pre-1.0), conserve par certains outils.
            Block::Packet(pb) => match linktypes.get(pb.interface_id as usize) {
                Some(&link_type) => {
                    outcome.frames += 1;
                    on_packet(link_type, &pb.data);
                }
                None => outcome.unknown_interface += 1,
            },
            // Le Simple Packet Block ne porte pas d'`interface_id` : il vient
            // de la premiere interface de la section, meme quand elle en
            // decrit plusieurs (pcapng §4.4, #383).
            Block::SimplePacket(spb) => match linktypes.first() {
                Some(&link_type) => {
                    outcome.frames += 1;
                    on_packet(link_type, &spb.data);
                }
                None => outcome.unknown_interface += 1,
            },
            _ => {}
        }
    }

    outcome
}

fn read_pcap(reader: BufReader<File>, on_packet: &mut impl FnMut(LinkType, &[u8])) -> ReadOutcome {
    let mut outcome = ReadOutcome::default();

    let mut reader = match PcapReader::new(reader) {
        Ok(r) => r,
        Err(e) => {
            outcome.truncated_by = Some(format!("en-tete pcap illisible ({e})"));
            return outcome;
        }
    };

    // Un pcap classique n'a qu'un seul LINKTYPE, dans son en-tete de fichier.
    let link_type = LinkType::from(u32::from(reader.header().datalink));

    // `next_raw_packet` plutot que `next_packet` : ce dernier rejette
    // `orig_len > snap_len` comme invalide, ce qui est trop strict. Une trame
    // tronquee a la capture a legitimement une longueur de fil superieure au
    // snaplen declare, et libpcap l'accepte. Sur le corpus, cette validation
    // faisait tomber une capture de 3 584 trames a 4. On ne lit de toute
    // facon que `data`.
    while let Some(packet) = reader.next_raw_packet() {
        match packet {
            Ok(packet) => {
                outcome.frames += 1;
                on_packet(link_type, &packet.data);
            }
            Err(e) => {
                outcome.truncated_by = Some(format!(
                    "paquet illisible apres {} trames ({e})",
                    outcome.frames
                ));
                break;
            }
        }
    }

    outcome
}

use packet_parser::{ApplicationProtocol, PacketFlow, TransportDetails, TransportProtocol};
use std::collections::HashMap;
use std::net::IpAddr;
use std::time::Instant;

#[derive(Hash, Eq, PartialEq, Clone, Copy, Debug)]
struct Key {
    a: (IpAddr, u16),
    b: (IpAddr, u16),
    tcp: bool,
}

fn key_of(flow: &PacketFlow<'_>) -> Option<(Key, u8)> {
    let i = flow.internet.as_ref()?;
    let t = flow.transport.as_ref()?;
    let (s, d) = (i.source?, i.destination?);
    let tcp = match t.protocol {
        TransportProtocol::Tcp => true,
        TransportProtocol::Udp => false,
        _ => return None,
    };
    let x = (s, t.source_port?);
    let y = (d, t.destination_port?);
    // Cle bidirectionnelle : les deux sens de la conversation partagent l'entree.
    Some(if x <= y {
        (Key { a: x, b: y, tcp }, 0)
    } else {
        (Key { a: y, b: x, tcp }, 1)
    })
}

#[derive(Default)]
struct Entry {
    label: Option<ApplicationProtocol>,
    fins: u8,
}

const NS: [u32; 6] = [2, 3, 4, 5, 8, 16];

// Variantes de contraintes en plus de N : (nom, PT constant, horodatage
// non decroissant, ports exclus).
const VARIANTS: [(&str, bool, bool, bool); 6] = [
    ("seq seule (base)", false, false, false),
    ("+ PT constant", true, false, false),
    ("+ horodatage", false, true, false),
    ("+ PT + horodatage", true, true, false),
    ("+ ports exclus", false, false, true),
    ("les trois", true, true, true),
];
const EXCLUDED_PORTS: [u16; 2] = [3389, 443];
const SUSPECT_PORTS: [u16; 3] = [3389, 7001, 443];

#[derive(Default)]
struct VarRun {
    last_seq: u16,
    last_ts: u32,
    last_pt: u8,
    total: u32,
    run: [u32; VARIANTS.len()],
    max_run: [u32; VARIANTS.len()],
    ports: (u16, u16),
    named5: [u32; VARIANTS.len()],
    ts_back: u32,
    first: Vec<u8>,
}

#[derive(Default)]
struct RtpRun {
    last_seq: u16,
    run: u32,
    max_run: u32,
    first: Vec<u8>,
    // paquets du flux deja vus, par seuil, avant confirmation
    total: u32,
}

#[derive(Default)]
struct Stats {
    frames: u64,
    l4_payload: u64,
    unknown: u64,
    unknown_tcp: u64,
    unknown_udp: u64,
    recovered: HashMap<String, u64>,
    conflicts: HashMap<String, u64>,
    pinned_flows: u64,
    peak_live_evict: usize,
    peak_live_noevict: usize,
    max_entry_bytes: usize,
    rtp_named: [u64; NS.len()],
    rtp_candidates: u64,
    rtp_streams: HashMap<(String, Key, u32), RtpRun>,
    rtp_lost_before: [u64; NS.len()],
    var_streams: HashMap<(String, Key, u32), VarRun>,
    var_named: [[u64; NS.len()]; VARIANTS.len()],
    var_susp: [[u64; NS.len()]; VARIANTS.len()],
    var_sticky: [[u64; NS.len()]; VARIANTS.len()],
    unk_flow: HashMap<(String, Key), (u64, u64)>, // (unknown tcp, recovered)
    labeled_flow: std::collections::HashSet<(String, Key)>,
    read_issues: Vec<String>,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut files = Vec::new();
    for a in std::env::args().skip(1) {
        collect_pcaps(Path::new(&a), &mut files);
    }
    let mut st = Stats::default();
    let (mut t_parse, mut t_track) = (0f64, 0f64);
    for f in &files {
        let mut pk: Vec<(LinkType, Vec<u8>)> = Vec::new();
        // Une lecture incomplete doit se voir dans le rapport : sinon les
        // totaux decrivent un corpus ampute sans le dire.
        match for_each_packet(f, &mut |lt, b| pk.push((lt, b.to_vec()))) {
            Ok(outcome) => {
                if let Some(why) = outcome.truncated_by {
                    st.read_issues.push(format!("{} : {why}", f.display()));
                }
                if outcome.unknown_interface > 0 {
                    st.read_issues.push(format!(
                        "{} : {} paquets d'interface inconnue",
                        f.display(),
                        outcome.unknown_interface
                    ));
                }
            }
            Err(e) => st
                .read_issues
                .push(format!("{} : illisible ({e})", f.display())),
        }
        let t0 = Instant::now();
        for (lt, b) in &pk {
            std::hint::black_box(parse(*lt, b).ok());
        }
        t_parse += t0.elapsed().as_secs_f64();

        let fname = f.file_name().unwrap().to_string_lossy().to_string();
        let t1 = Instant::now();
        let mut table: HashMap<Key, Entry> = HashMap::new();
        let mut peak_noevict = 0usize;
        let mut seen: std::collections::HashSet<Key> = Default::default();
        for (lt, b) in &pk {
            st.frames += 1;
            let Ok(root) = parse(*lt, b) else { continue };
            // Chaque niveau d'un tunnel est une conversation a part.
            for flow in root.flatten() {
                let Some(t) = flow.transport.as_ref() else {
                    continue;
                };
                let payload_len = t.payload.map_or(0, |p| p.len());
                let Some((key, dir)) = key_of(flow) else {
                    continue;
                };
                seen.insert(key);
                peak_noevict = peak_noevict.max(seen.len());
                let label = flow.application.as_ref().map(|a| a.protocol);
                let unknown = matches!(label, None | Some(ApplicationProtocol::Unknown));
                let (mut syn_only, mut fin, mut rst) = (false, false, false);
                if let Some(TransportDetails::Tcp(tcp)) = &t.details {
                    syn_only = tcp.header.syn && !tcp.header.ack;
                    fin = tcp.header.fin;
                    rst = tcp.header.rst;
                }
                let entry = table.entry(key).or_default();
                if syn_only {
                    // Nouvelle connexion : on oublie l'epinglage (reutilisation de port).
                    entry.label = None;
                    entry.fins = 0;
                }
                if payload_len > 0 {
                    st.l4_payload += 1;
                    if unknown {
                        st.unknown += 1;
                        if key.tcp {
                            st.unknown_tcp += 1;
                            let uf = st.unk_flow.entry((fname.clone(), key)).or_default();
                            uf.0 += 1;
                            if let Some(l) = entry.label {
                                uf.1 += 1;
                                *st.recovered.entry(l.label().to_string()).or_default() += 1;
                            }
                        } else {
                            st.unknown_udp += 1;
                            // RTP : confirmation par flux.
                            let p = t.payload.unwrap();
                            if p.len() >= 12 && p[0] >> 6 == 2 {
                                st.rtp_candidates += 1;
                                let seq = u16::from_be_bytes([p[2], p[3]]);
                                let ssrc = u32::from_be_bytes([p[8], p[9], p[10], p[11]]);
                                let r = st
                                    .rtp_streams
                                    .entry((fname.clone(), key, ssrc))
                                    .or_default();
                                if r.total > 0 && seq == r.last_seq.wrapping_add(1) {
                                    r.run += 1;
                                } else {
                                    r.run = 1;
                                }
                                r.max_run = r.max_run.max(r.run);
                                if r.first.is_empty() {
                                    r.first = p[..p.len().min(16)].to_vec();
                                }
                                r.last_seq = seq;
                                r.total += 1;
                                // Variantes de contraintes.
                                let ts = u32::from_be_bytes([p[4], p[5], p[6], p[7]]);
                                let pt = p[1] & 0x7f;
                                let v = st
                                    .var_streams
                                    .entry((fname.clone(), key, ssrc))
                                    .or_default();
                                v.ports = (key.a.1, key.b.1);
                                let seq_ok = v.total > 0 && seq == v.last_seq.wrapping_add(1);
                                let pt_ok = pt == v.last_pt;
                                let ts_ok = (ts.wrapping_sub(v.last_ts) as i32) >= 0;
                                let excluded = EXCLUDED_PORTS.contains(&key.a.1)
                                    || EXCLUDED_PORTS.contains(&key.b.1);
                                let suspect = SUSPECT_PORTS.contains(&key.a.1)
                                    || SUSPECT_PORTS.contains(&key.b.1);
                                for (vi, (_, use_pt, use_ts, use_excl)) in
                                    VARIANTS.iter().enumerate()
                                {
                                    let cont = seq_ok && (!use_pt || pt_ok) && (!use_ts || ts_ok);
                                    v.run[vi] = if *use_excl && excluded {
                                        0
                                    } else if cont {
                                        v.run[vi] + 1
                                    } else {
                                        1
                                    };
                                    v.max_run[vi] = v.max_run[vi].max(v.run[vi]);
                                    if v.run[vi] >= 5 {
                                        v.named5[vi] += 1;
                                    }
                                    for (ni, n) in NS.iter().enumerate() {
                                        if v.max_run[vi] >= *n && !(*use_excl && excluded) {
                                            st.var_sticky[vi][ni] += 1;
                                        }
                                        if v.run[vi] >= *n {
                                            st.var_named[vi][ni] += 1;
                                            if suspect {
                                                st.var_susp[vi][ni] += 1;
                                            }
                                        }
                                    }
                                }
                                if seq_ok && !ts_ok {
                                    v.ts_back += 1;
                                }
                                if v.first.is_empty() {
                                    v.first = p[..p.len().min(14)].to_vec();
                                }
                                v.last_seq = seq;
                                v.last_ts = ts;
                                v.last_pt = pt;
                                v.total += 1;
                                for (i, n) in NS.iter().enumerate() {
                                    if r.run >= *n {
                                        st.rtp_named[i] += 1;
                                    } else {
                                        st.rtp_lost_before[i] += 1;
                                    }
                                }
                            }
                        }
                    } else if key.tcp {
                        let l = label.unwrap();
                        st.labeled_flow.insert((fname.clone(), key));
                        match entry.label {
                            None => {
                                entry.label = Some(l);
                                st.pinned_flows += 1;
                            }
                            Some(prev) if prev != l => {
                                *st.conflicts
                                    .entry(format!("{} -> {}", prev.label(), l.label()))
                                    .or_default() += 1;
                                entry.label = Some(l); // l'etiquette la plus recente gagne
                            }
                            _ => {}
                        }
                    }
                }
                if rst
                    || (fin && {
                        // Un FIN par sens : un FIN retransmis ne ferme rien.
                        entry.fins |= 1 << dir;
                        entry.fins == 0b11
                    })
                {
                    table.remove(&key);
                }
                st.peak_live_evict = st.peak_live_evict.max(table.len());
            }
        }
        st.peak_live_noevict = st.peak_live_noevict.max(peak_noevict);
        t_track += t1.elapsed().as_secs_f64();
        let _ = &mut st.max_entry_bytes;
    }

    println!("fichiers : {}", files.len());
    if st.read_issues.is_empty() {
        println!("lectures : toutes completes");
    } else {
        println!(
            "LECTURES INCOMPLETES ({}) : les totaux sont partiels",
            st.read_issues.len()
        );
        for issue in &st.read_issues {
            println!("   {issue}");
        }
    }
    println!("trames : {}  avec charge L4 : {}", st.frames, st.l4_payload);
    println!(
        "Unknown (charge non vide) : {}  dont TCP {} / UDP {}",
        st.unknown, st.unknown_tcp, st.unknown_udp
    );
    let rec: u64 = st.recovered.values().sum();
    println!(
        "TCP de suite recuperes par l'epinglage : {} ({:.1} % des Unknown TCP)",
        rec,
        100.0 * rec as f64 / st.unknown_tcp.max(1) as f64
    );
    let mut v: Vec<_> = st.recovered.iter().collect();
    v.sort_by(|a, b| b.1.cmp(a.1));
    for (k, n) in v {
        println!("   {k:<14} {n}");
    }
    let (mut never, mut never_n, mut gap) = (0u64, 0u64, 0u64);
    let mut ports: HashMap<u16, u64> = HashMap::new();
    for ((f, k), (u, r)) in &st.unk_flow {
        if st.labeled_flow.contains(&(f.clone(), *k)) {
            gap += u - r;
        } else {
            never += u;
            never_n += 1;
            *ports.entry(k.a.1.min(k.b.1)).or_default() += u;
        }
    }
    println!(
        "Unknown TCP restants : dans {never_n} conversations jamais etiquetees : {never} ; avant la 1re etiquette ou apres un SYN : {gap}"
    );
    let mut pv: Vec<_> = ports.into_iter().collect();
    pv.sort_by_key(|b| std::cmp::Reverse(b.1));
    println!(
        "   ports (plus petit) des conversations jamais etiquetees : {:?}",
        &pv[..pv.len().min(12)]
    );
    println!("conversations epinglees : {}", st.pinned_flows);
    let mut c: Vec<_> = st.conflicts.iter().collect();
    c.sort_by(|a, b| b.1.cmp(a.1));
    println!("conflits d'etiquette dans une meme conversation TCP :");
    for (k, n) in c.iter().take(15) {
        println!("   {k:<30} {n}");
    }
    println!(
        "conversations TCP/UDP simultanees (par fichier, max) : sans eviction {}  avec FIN/RST {}",
        st.peak_live_noevict, st.peak_live_evict
    );
    println!(
        "RTP candidats (UDP Unknown, version 2) : {}",
        st.rtp_candidates
    );
    for (i, n) in NS.iter().enumerate() {
        let streams = st
            .rtp_streams
            .values()
            .filter(|r| r.run >= *n || false)
            .count();
        let _ = streams;
        println!(
            "   N={n:<2} nommes {:>8}  laisses Unknown (avant confirmation) {:>8}",
            st.rtp_named[i], st.rtp_lost_before[i]
        );
    }
    // Flux candidats : detail, pour juger les faux positifs a la main.
    let mut rows: Vec<_> = st.rtp_streams.iter().collect();
    rows.sort_by_key(|b| std::cmp::Reverse(b.1.total));
    println!("flux RTP candidats (fichier, ports, ssrc, paquets) :");
    for ((f, k, ssrc), r) in rows.iter().take(45) {
        println!(
            "   {f:<36} {}-{} ssrc={ssrc:08x} n={} maxrun={} {}",
            k.a.1,
            k.b.1,
            r.total,
            r.max_run,
            r.first
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        );
    }
    for n in [2u32, 3, 5, 8] {
        let c = st.rtp_streams.values().filter(|r| r.max_run >= n).count();
        let tiny = st
            .rtp_streams
            .values()
            .filter(|r| r.max_run >= n && r.total < 30)
            .count();
        println!("N={n}: flux confirmes {c} dont < 30 paquets {tiny}");
    }
    println!("flux candidats au total : {}", st.rtp_streams.len());

    println!(
        "\n=== Contraintes en plus de N (trames nommees / dont sur ports suspects 3389, 7001, 443) ==="
    );
    print!("{:<22}", "variante");
    for n in NS {
        print!(" | N={n:<2}      ");
    }
    println!();
    for (vi, (name, ..)) in VARIANTS.iter().enumerate() {
        print!("{name:<22}");
        for ni in 0..NS.len() {
            print!(" | {:>6}/{:<4}", st.var_named[vi][ni], st.var_susp[vi][ni]);
        }
        println!();
    }
    println!("\n=== Confirmation collante (un flux confirme le reste) ===");
    for (vi, (name, ..)) in VARIANTS.iter().enumerate() {
        print!("{name:<22}");
        for (n, named) in NS.iter().zip(st.var_sticky[vi]) {
            print!(" | N={n:<2} {named:>6}");
        }
        println!();
    }
    println!("\nflux ou l'horodatage recule a numero de sequence consecutif (N=5) :");
    let mut tb: Vec<_> = st
        .var_streams
        .iter()
        .filter(|(_, v)| v.ts_back > 0)
        .collect();
    tb.sort_by_key(|(_, v)| std::cmp::Reverse(v.named5[0] - v.named5[2]));
    for ((f, _, ssrc), v) in tb.iter().take(12) {
        println!(
            "   {f} {}-{} ssrc={ssrc:08x} n={} reculs={} nommes base={} +ts={} +PT={} {}",
            v.ports.0,
            v.ports.1,
            v.total,
            v.ts_back,
            v.named5[0],
            v.named5[2],
            v.named5[1],
            v.first
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        );
    }
    println!("\nflux confirmes a N=5, par variante, et flux de la base perdus :");
    for (vi, (name, ..)) in VARIANTS.iter().enumerate().skip(1) {
        let lost: Vec<_> = st
            .var_streams
            .iter()
            .filter(|(_, v)| v.max_run[0] >= 5 && v.max_run[vi] < 5)
            .collect();
        let kept = st
            .var_streams
            .values()
            .filter(|v| v.max_run[vi] >= 5)
            .count();
        println!(
            "  {name}: {kept} flux confirmes, {} perdus par rapport a la base",
            lost.len()
        );
        for ((f, _, ssrc), v) in lost.iter().take(8) {
            println!(
                "     perdu : {f} {}-{} ssrc={ssrc:08x} n={} runmax base={} variante={}",
                v.ports.0, v.ports.1, v.total, v.max_run[0], v.max_run[vi]
            );
        }
    }
    println!(
        "temps : parse seul {:.2}s, parse + suivi {:.2}s (+{:.0} %)",
        t_parse,
        t_track,
        100.0 * (t_track - t_parse) / t_parse
    );
    Ok(())
}

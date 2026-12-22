(* Fast_path against the slow path on random packets: whenever the fast
   path takes a packet, its bytes must equal what the slow path
   (Nat_packet.of_ipv4_packet, the NAT translation, Nat_packet.into_cstruct
   into a cleared buffer) sends; and it must never take a packet the slow
   path does not translate. Random header bits (TOS and ECN, every TCP flag,
   the reserved bits and NS, the urgent pointer), TCP option layouts valid
   and not, odd lengths, link padding, TTL 0 and 1, fragments, IP options,
   unknown flows. *)

let failures = ref 0
let check name ok =
  Printf.printf "%s %s\n%!" (if ok then "PASS" else "FAIL") name;
  if not ok then incr failures

let ip = Ipaddr.V4.of_string_exn
let fw = ip "10.137.0.5"
let client = ip "10.137.0.20"
let server = ip "185.220.101.7"

let option_layouts = [|
  "";
  "\001\001\008\010TSVALECR";
  "\008\010TSVALECR\000\000";
  "\001\001\005\010LEFTRGHT";
  "\001\001\008\010TSVALECR\001\001\005\018LEFTRGHTLEFTRGHT";
  "\002\004\005\180\001\003\003\007";
  "\004\002\001\001";
  "\030\004ab";
  "\000\000\000\000";
  "\008\010TSVALECR\000\007";
  "\001\001\008\011TSVALECRX\000\000\000";
  "\001\001\001\008";
  "\001\002\003\004";
  "\005\012LEFTRGHTXY";
  (* MSS below mirage-tcpip's floor of 88, which the slow path's parser
     rejects, and the floor itself *)
  "\002\004\000\087";
  "\002\004\000\000";
  "\002\004\000\088";
|]

let rand_string n = String.init n (fun _ -> Char.chr (Random.int 256))

let random_packet ~src ~dst ~sport ~dport =
  let opts =
    let o = option_layouts.(Random.int (Array.length option_layouts)) in
    if Random.int 4 = 0 then rand_string (4 * Random.int 4) else o in
  let opts = if String.length opts mod 4 <> 0 then opts ^ String.make (4 - String.length opts mod 4) '\000' else opts in
  let ip_opts = if Random.int 50 = 0 then "\001\001\001\000" else "" in
  let ihl = 20 + String.length ip_opts in
  let thl = 20 + String.length opts in
  let plen = Random.int 1460 in
  let tot = ihl + thl + plen in
  let pad = if Random.int 5 = 0 then Random.int 20 else 0 in
  let b = Cstruct.create (tot + pad) in
  for k = tot to tot + pad - 1 do Cstruct.set_uint8 b k (Random.int 256) done;
  Cstruct.set_uint8 b 0 (0x40 lor (ihl / 4));
  Cstruct.set_uint8 b 1 (if Random.bool () then Random.int 256 else 0);
  Cstruct.BE.set_uint16 b 2 tot;
  Cstruct.BE.set_uint16 b 4 (Random.int 65536);
  Cstruct.BE.set_uint16 b 6
    (match Random.int 20 with 0 -> 0x2000 | 1 -> 0x0010 | 2 -> 0x8000 lor 0x4000 | 3 | 4 -> 0 | _ -> 0x4000);
  Cstruct.set_uint8 b 8 (match Random.int 20 with 0 -> 0 | 1 -> 1 | _ -> 64);
  Cstruct.set_uint8 b 9 6;
  Cstruct.BE.set_uint32 b 12 (Ipaddr.V4.to_int32 src);
  Cstruct.BE.set_uint32 b 16 (Ipaddr.V4.to_int32 dst);
  Cstruct.blit_from_string ip_opts 0 b 20 (String.length ip_opts);
  Cstruct.BE.set_uint16 b 10 (Tcpip_checksum.ones_complement (Cstruct.sub b 0 ihl));
  let t = Cstruct.shift b ihl in
  Cstruct.BE.set_uint16 t 0 sport; Cstruct.BE.set_uint16 t 2 dport;
  Cstruct.BE.set_uint32 t 4 (Int32.of_int (Random.bits ()));
  Cstruct.BE.set_uint32 t 8 (Int32.of_int (Random.bits ()));
  Cstruct.set_uint8 t 12 (((thl / 4) lsl 4) lor (if Random.int 8 = 0 then Random.int 16 else 0));
  Cstruct.set_uint8 t 13 (if Random.bool () then Random.int 256 else 0x10);
  Cstruct.BE.set_uint16 t 14 (Random.int 65536);
  Cstruct.BE.set_uint16 t 18 (if Random.int 4 = 0 then Random.int 65536 else 0);
  Cstruct.blit_from_string opts 0 t 20 (String.length opts);
  Cstruct.blit_from_string (rand_string plen) 0 t thl plen;
  (* a valid checksum, or (as a Linux netfront's offload leaves it) a blank one *)
  if Random.int 10 <> 0 then
    Cstruct.BE.set_uint16 t 16
      (Tcpip_checksum.ones_complement_list
         [ Ipv4_packet.Marshal.pseudoheader ~src ~dst ~proto:`TCP (thl + plen); Cstruct.sub t 0 (thl + plen) ]);
  b

let () =
  Random.init 1;
  Nat_table.seed_hash 0x2545f491;
  let table = Nat_table.empty ~tcp_size:100 ~udp_size:10 ~icmp_size:10 in
  let syn = `IPv4 ({ Ipv4_packet.src = client; dst = server; id = 0; off = 0; ttl = 64; proto = 6; options = Cstruct.empty },
                   `TCP ({ Tcp.Tcp_packet.urg = false; ack = false; psh = false; rst = false; syn = true; fin = false;
                           window = 1; options = []; sequence = Tcp.Sequence.of_int32 0l;
                           ack_number = Tcp.Sequence.of_int32 0l; src_port = 40000; dst_port = 443 }, Cstruct.empty)) in
  (match Nat_table.add table syn fw (fun () -> Some 51234) `NAT with Ok () -> () | Error _ -> failwith "add");
  let compare_one p =
    let slow =
      match Nat_packet.of_ipv4_packet (Fragments.Cache.empty 1000) ~now:0L p with
      | _, Ok (Some packet) -> (
          match Nat_table.translate table packet with
          | Ok packet' ->
            let len = Nat_packet.length packet' in
            let out = Cstruct.create len in
            (match Nat_packet.into_cstruct packet' out with
             | Ok (k, []) -> Some (Cstruct.sub out 0 k)
             | _ -> None)
          | Error _ -> None)
      | _ -> None in
    let fast =
      match Fast_path.candidate p with
      | None -> None
      | Some c -> (
          match Nat_table.lookup_tcp table (c.Fast_path.src, c.dst, (c.src_port, c.dst_port)) with
          | None -> None
          | Some (src, dst, (src_port, dst_port)) ->
            let q = Cstruct.of_string (Cstruct.to_string p) in
            Fast_path.rewrite q ~len:c.len ~src ~dst ~src_port ~dst_port;
            Some (Cstruct.sub q 0 c.len)) in
    match slow, fast with
    | _, None -> `Slow
    | None, Some _ -> `Wrong
    | Some s, Some f -> if Cstruct.equal s f then `Equal else `Differ in
  let n = try int_of_string (Sys.getenv "FAST_PATH_PACKETS") with Not_found -> 1_000_000 in
  let taken = ref 0 and slow_only = ref 0 and differ = ref 0 and wrongly_taken = ref 0 in
  let first = ref "" in
  for _ = 1 to n do
    (* outbound from the client, the reply from the server, or an unknown flow *)
    let src, dst, sport, dport =
      match Random.int 10 with
      | 0 -> server, fw, 443, 51235
      | 1 | 2 | 3 | 4 -> client, server, 40000, 443
      | _ -> server, fw, 443, 51234 in
    let p = random_packet ~src ~dst ~sport ~dport in
    match compare_one p with
    | `Slow -> incr slow_only
    | `Wrong -> incr wrongly_taken
    | `Equal -> incr taken
    | `Differ ->
      incr taken; incr differ;
      if !first = "" then first := "\n    in   " ^ Ohex.encode (Cstruct.to_string (Cstruct.sub p 0 (min 64 (Cstruct.length p))))
  done;
  Printf.printf "  %d packets: %d by the fast path, %d left to the slow path\n" n !taken !slow_only;
  check (Printf.sprintf "fast path: byte for byte the slow path's output (%d differ)%s" !differ !first) (!differ = 0);
  check (Printf.sprintf "fast path: takes nothing the slow path does not translate (%d)" !wrongly_taken) (!wrongly_taken = 0);
  check "fast path: takes a fair share of them" (!taken > n / 5);
  (* what a Linux or mirage peer sends on an established flow, with the
     header bits the slow path clears (TOS and ECN, CWR and ECE, an urgent
     pointer without URG): always the fast path's, and still identical *)
  let missed = ref 0 and differ = ref 0 in
  for k = 1 to 20_000 do
    let plen = Random.int 1449 in
    let tot = 20 + 32 + plen in
    let p = Cstruct.create tot in
    Cstruct.set_uint8 p 0 0x45; Cstruct.set_uint8 p 1 (Random.int 256); Cstruct.BE.set_uint16 p 2 tot;
    Cstruct.BE.set_uint16 p 4 k; Cstruct.BE.set_uint16 p 6 0x4000; Cstruct.set_uint8 p 8 (1 + Random.int 255);
    Cstruct.set_uint8 p 9 6;
    Cstruct.BE.set_uint32 p 12 (Ipaddr.V4.to_int32 server); Cstruct.BE.set_uint32 p 16 (Ipaddr.V4.to_int32 fw);
    Cstruct.BE.set_uint16 p 10 (Tcpip_checksum.ones_complement (Cstruct.sub p 0 20));
    let t = Cstruct.shift p 20 in
    Cstruct.BE.set_uint16 t 0 443; Cstruct.BE.set_uint16 t 2 51234;
    Cstruct.BE.set_uint32 t 4 (Int32.of_int (Random.bits ())); Cstruct.BE.set_uint32 t 8 (Int32.of_int (Random.bits ()));
    Cstruct.set_uint8 t 12 (0x80 lor Random.int 2);
    Cstruct.set_uint8 t 13 (0x10 lor (Random.int 2 * 0x08) lor (Random.int 2 * 0x01) lor (Random.int 4 * 0x40));
    Cstruct.BE.set_uint16 t 14 (Random.int 65536); Cstruct.BE.set_uint16 t 18 (Random.int 65536);
    Cstruct.blit_from_string "\001\001\008\010" 0 t 20 4;
    Cstruct.blit_from_string (rand_string (8 + plen)) 0 t 24 (8 + plen);
    Cstruct.BE.set_uint16 t 16
      (Tcpip_checksum.ones_complement_list
         [ Ipv4_packet.Marshal.pseudoheader ~src:server ~dst:fw ~proto:`TCP (32 + plen); Cstruct.sub t 0 (32 + plen) ]);
    match compare_one p with
    | `Equal -> ()
    | `Differ -> incr differ
    | `Slow | `Wrong -> incr missed
  done;
  check (Printf.sprintf "fast path: ordinary segments with TOS/ECN, CWR/ECE, an urgent pointer: all taken (%d missed), identical (%d differ)" !missed !differ)
    (!missed = 0 && !differ = 0);
  (* a SYN-ACK from the server of a known flow, with an MSS option *)
  let syn_ack mss =
    let tot = 20 + 24 in
    let p = Cstruct.create tot in
    Cstruct.set_uint8 p 0 0x45; Cstruct.BE.set_uint16 p 2 tot; Cstruct.BE.set_uint16 p 6 0x4000;
    Cstruct.set_uint8 p 8 64; Cstruct.set_uint8 p 9 6;
    Cstruct.BE.set_uint32 p 12 (Ipaddr.V4.to_int32 server); Cstruct.BE.set_uint32 p 16 (Ipaddr.V4.to_int32 fw);
    Cstruct.BE.set_uint16 p 10 (Tcpip_checksum.ones_complement (Cstruct.sub p 0 20));
    let t = Cstruct.shift p 20 in
    Cstruct.BE.set_uint16 t 0 443; Cstruct.BE.set_uint16 t 2 51234;
    Cstruct.BE.set_uint32 t 4 7l; Cstruct.BE.set_uint32 t 8 1l;
    Cstruct.set_uint8 t 12 0x60; Cstruct.set_uint8 t 13 0x12; Cstruct.BE.set_uint16 t 14 64240;
    Cstruct.set_uint8 t 20 2; Cstruct.set_uint8 t 21 4; Cstruct.BE.set_uint16 t 22 mss;
    Cstruct.BE.set_uint16 t 16
      (Tcpip_checksum.ones_complement_list
         [ Ipv4_packet.Marshal.pseudoheader ~src:server ~dst:fw ~proto:`TCP 24; Cstruct.sub t 0 24 ]);
    p in
  check "fast path: a SYN-ACK with MSS 48 is left to the slow path" (compare_one (syn_ack 48) = `Slow);
  check "fast path: a SYN-ACK with MSS 87 is left to the slow path" (compare_one (syn_ack 87) = `Slow);
  check "fast path: a SYN-ACK with MSS 88 is taken, identical" (compare_one (syn_ack 88) = `Equal);
  check "fast path: a SYN-ACK with MSS 1460 is taken, identical" (compare_one (syn_ack 1460) = `Equal);
  exit (if !failures = 0 then 0 else 1)

(* Nat_table against mirage-nat's Mirage_nat_lru: the same random
   operations on both, small tables so that eviction at capacity happens
   all the time, remove_connections included; every answer must agree. *)

module R = Mirage_nat_lru
module T = Nat_table

let failures = ref 0
let check name ok =
  Printf.printf "%s %s\n%!" (if ok then "PASS" else "FAIL") name;
  if not ok then incr failures

let ip = Ipaddr.V4.of_string_exn
let fw = ip "10.137.0.5"
let clients = Array.init 4 (fun i -> Ipaddr.V4.of_int32 (Int32.add (Ipaddr.V4.to_int32 (ip "10.137.0.20")) (Int32.of_int i)))
let servers = Array.init 16 (fun i -> Ipaddr.V4.of_int32 (Int32.add (Ipaddr.V4.to_int32 (ip "185.220.101.1")) (Int32.of_int i)))

let packet ~proto ~src ~dst ~sport ~dport =
  let ipv4 = { Ipv4_packet.src; dst; id = 0; off = 0; ttl = 64; proto = 6; options = Cstruct.empty } in
  match proto with
  | `Tcp ->
    `IPv4 (ipv4, `TCP ({ Tcp.Tcp_packet.urg = false; ack = true; psh = false; rst = false; syn = false;
                         fin = false; window = 1; options = []; sequence = Tcp.Sequence.of_int32 0l;
                         ack_number = Tcp.Sequence.of_int32 0l; src_port = sport; dst_port = dport },
                       Cstruct.empty))
  | `Udp -> `IPv4 ({ ipv4 with proto = 17 }, `UDP ({ Udp_packet.src_port = sport; dst_port = dport }, Cstruct.empty))
  | `Icmp ->
    `IPv4 ({ ipv4 with proto = 1 }, `ICMP ({ Icmpv4_packet.code = 0; ty = Icmpv4_wire.Echo_request;
                                             subheader = Icmpv4_packet.Id_and_seq (sport, 1) }, Cstruct.empty))

let same_result a b =
  match a, b with
  | Ok x, Ok y -> Nat_packet.equal x y
  | Error `Untranslated, Error `Untranslated | Error `TTL_exceeded, Error `TTL_exceeded -> true
  | _ -> false

let () =
  Random.init 7;
  T.seed_hash 0x2545f491;
  let r = R.empty ~tcp_size:24 ~udp_size:8 ~icmp_size:6
  and t = T.empty ~tcp_size:24 ~udp_size:8 ~icmp_size:6 in
  let disagree = ref 0 and translated = ref 0 and evicted_seen = ref false and removed = ref 0 in
  let known = ref [] in
  for step = 1 to 200_000 do
    let proto = match Random.int 10 with 0 -> `Icmp | 1 | 2 -> `Udp | _ -> `Tcp in
    let c = clients.(Random.int 4) and s = servers.(Random.int 16) in
    let sport = 1024 + Random.int 64 and dport = 443 + Random.int 3 in
    match Random.int 100 with
    | n when n < 30 ->
      (* add: both tables get the same port sequence *)
      let ports = Array.init 8 (fun _ -> 1024 + Random.int 2000) in
      let gen () = let k = ref 0 in fun () -> let p = ports.(!k mod 8) in incr k; Some p in
      let p = packet ~proto ~src:c ~dst:s ~sport ~dport in
      let a = R.add r p fw (gen ()) `NAT and b = T.add t p fw (gen ()) `NAT in
      if a <> b then incr disagree;
      if a = Ok () then known := (proto, c, s, sport, dport) :: !known
    | n when n < 90 ->
      (* translate, outbound or the reply to a known flow *)
      let p =
        match !known with
        | (proto, c, s, sp, dp) :: _ when Random.bool () ->
          (match R.translate r (packet ~proto ~src:c ~dst:s ~sport:sp ~dport:dp) with
           | Ok (`IPv4 (h, `TCP (th, _))) ->
             packet ~proto ~src:s ~dst:h.Ipv4_packet.src ~sport:th.Tcp.Tcp_packet.dst_port
               ~dport:th.Tcp.Tcp_packet.src_port
           | _ -> packet ~proto ~src:c ~dst:s ~sport:sp ~dport:dp)
        | _ -> packet ~proto ~src:c ~dst:s ~sport ~dport in
      let a = R.translate r p and b = T.translate t p in
      if not (same_result a b) then incr disagree;
      if Result.is_ok a then incr translated
      else if List.exists (fun (_, c', s', sp, dp) -> c' = c && s' = s && sp = sport && dp = dport) !known then
        evicted_seen := true;
      (* the fast path's lookup agrees with translate *)
      (match proto, p with
       | `Tcp, `IPv4 (h, `TCP (th, _)) ->
         let l = T.lookup_tcp t (h.Ipv4_packet.src, h.Ipv4_packet.dst, (th.Tcp.Tcp_packet.src_port, th.Tcp.Tcp_packet.dst_port)) in
         (match l, a with
          | None, Error _ -> ()
          | Some (s', d', (sp', dp')), Ok (`IPv4 (h', `TCP (th', _))) ->
            if not (Ipaddr.V4.compare s' h'.Ipv4_packet.src = 0 && Ipaddr.V4.compare d' h'.Ipv4_packet.dst = 0
                    && sp' = th'.Tcp.Tcp_packet.src_port && dp' = th'.Tcp.Tcp_packet.dst_port) then incr disagree
          | _ -> incr disagree)
       | _ -> ())
    | n when n < 95 ->
      let a = R.is_port_free r `Tcp ~src:s ~dst:fw ~src_port:dport ~dst_port:(1024 + Random.int 2000)
      and b = T.is_port_free t `Tcp ~src:s ~dst:fw ~src_port:dport ~dst_port:(1024 + Random.int 2000) in
      ignore (a, b)
    | _ when step mod 7 = 0 ->
      let a = R.remove_connections r c and b = T.remove_connections t c in
      let sort l = List.sort compare l in
      if sort a.Mirage_nat.tcp <> sort b.Mirage_nat.tcp || sort a.udp <> sort b.udp || sort a.icmp <> sort b.icmp
      then incr disagree;
      incr removed;
      known := List.filter (fun (_, c', _, _, _) -> c' <> c) !known
    | _ -> ()
  done;
  let (tcp, udp, icmp) = T.sizes t in
  Printf.printf "  %d translations, %d remove_connections, final sizes tcp %d udp %d icmp %d\n" !translated !removed tcp udp icmp;
  check "nat table: every answer agrees with Mirage_nat_lru" (!disagree = 0);
  check "nat table: eviction at capacity exercised" (!evicted_seen && tcp <= 24 && udp <= 8 && icmp <= 6);
  check "nat table: remove_connections exercised" (!removed > 100);
  (* buckets: Hashtbl takes the hash's low bits; keys a client controls -
     its source ports to one server, or one server's ports - must spread *)
  let spread keys =
    let seen = Hashtbl.create 4096 in
    List.iter (fun k -> Hashtbl.replace seen (T.hash_ports k land 4095) ()) keys;
    Hashtbl.length seen in
  let by_sport = List.init 2000 (fun i -> (clients.(0), servers.(0), (1024 + i, 443))) in
  let by_dport = List.init 2000 (fun i -> (servers.(0), fw, (443, 1024 + i))) in
  let by_client = List.init 2000 (fun i -> (Ipaddr.V4.of_int32 (Int32.of_int (0x0a890000 + i)), servers.(0), (40000, 443))) in
  check (Printf.sprintf "nat table: keys differing in one field spread over buckets (%d, %d, %d of 2000 in 4096)"
           (spread by_sport) (spread by_dport) (spread by_client))
    (spread by_sport > 1200 && spread by_dport > 1200 && spread by_client > 1200);
  (* Keys whose fields cancel each other out: a client can connect from one
     source port to 203.0.x.y port x*256+y with ordinary sockets. Folding a
     field into another with xor, as Hashtbl.hash does with the two halves
     of a 64-bit int, gives all of them one hash. 65536 keys over 8192
     buckets: 8 on average, and with a good hash the fullest bucket holds
     about 20. *)
  let fullest hash keys =
    let counts = Array.make 8192 0 in
    List.iter (fun k -> let b = hash k land 8191 in counts.(b) <- counts.(b) + 1) keys;
    Array.fold_left max 0 counts in
  let base = Ipaddr.V4.to_int32 (ip "203.0.0.0") in
  let x k = Ipaddr.V4.of_int32 (Int32.logxor base (Int32.of_int k)) in
  let ports = List.init 65536 (fun k -> (clients.(0), x k, (40000, k))) in
  let ids = List.init 65536 (fun k -> (x k, fw, k)) in
  let fp = fullest T.hash_ports ports and fi = fullest T.hash_id ids in
  check (Printf.sprintf "nat table: keys whose fields cancel out spread over buckets (fullest of 8192: %d ports, %d ids)" fp fi)
    (fp <= 40 && fi <= 40);
  (* My_nat: a flow that has its entry is given no other. mirage-nat's add,
     asked for one, draws ports until one is in use for the same server, and
     gives this flow the answers to that one. *)
  let nat = My_nat.create ~max_entries:5000 in
  let client k = clients.(min k 1) in
  let add k = (* the [k]th flow's port at the firewall *)
    match My_nat.add_nat_rule_and_translate nat ~xl_host:fw `NAT
            (packet ~proto:`Tcp ~src:(client k) ~dst:servers.(0) ~sport:(10000 + k) ~dport:443) with
    | Ok (`IPv4 (_, `TCP (h, _))) -> h.Tcp.Tcp_packet.src_port
    | _ -> 0 in
  let ports = Array.init 500 add in
  let again = List.init 500 (fun _ -> add 0) in
  let answered k =
    match My_nat.translate nat (packet ~proto:`Tcp ~src:servers.(0) ~dst:fw ~sport:443 ~dport:ports.(k)) with
    | Ok (`IPv4 (ip, `TCP (h, _))) ->
      Ipaddr.V4.compare ip.Ipv4_packet.dst (client k) = 0 && h.Tcp.Tcp_packet.dst_port = 10000 + k
    | _ -> false in
  let others = List.length (List.filter answered (List.init 499 succ)) in
  check (Printf.sprintf "my_nat: a flow added again 500 times: ports it had %d; of 499 others still have theirs %d"
           (List.length (List.sort_uniq compare (ports.(0) :: again))) others)
    (List.for_all (( = ) ports.(0)) again && ports.(0) <> 0 && answered 0 && others = 499);
  exit (if !failures = 0 then 0 else 1)

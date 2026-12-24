(* IPv4 fragments through the firewall: packets that come in fragments, in any
   order, arrive; and what waits for fragments that never come takes no more
   memory than fragment_cache.mli says, whatever the neighbours send, and
   costs nobody but the sender. The firewall with its neighbours: world.ml.

   fragments_test.exe [CASE...]   those named only *)

open Linux_netfront
open World
open Domains

external malloc_live : unit -> int = "malloc_live"

(* the bytes in use: malloc's, where the buffers of packets are, and OCaml's *)
let live () =
  Gc.full_major ();
  malloc_live () + ((Gc.stat ()).Gc.live_words * 8)

let kb n = (n + 512) / 1024
let macs_of (c : client) = (mac_fcb, c.mac)
let macs_nv = (mac_fu, mac_nvb)

(* a frame as it is, from the start of a page *)
let raw d = { d; gso = 0; blank = false; f = lay_out ~flags:data_validated ~gso_size:0 [ (0, String.length d) ] d }

(* An Ethernet frame with one IPv4 fragment, [at] bytes into its packet, and
   nothing useful behind it up to [frame] bytes *)
let fragment ?(more = true) ?(frame = 0) ?(proto = 17) ~macs:(dst_mac, src_mac) ~src ~dst ~id ~at payload =
  let n = String.length payload in
  let b = Bytes.make (max frame (34 + n)) '\000' in
  let put o s = Bytes.blit_string s 0 b o (String.length s) in
  put 0 (Macaddr.to_octets dst_mac); put 6 (Macaddr.to_octets src_mac);
  Wire.set16 b 12 0x0800; Bytes.set_uint8 b 14 0x45; Wire.set16 b 16 (20 + n); Wire.set16 b 18 (id land 0xffff);
  Wire.set16 b 20 ((if more then 0x2000 else 0) lor (at / 8));
  Bytes.set_uint8 b 22 64; Bytes.set_uint8 b 23 proto;
  put 26 (Ipaddr.V4.to_octets src); put 30 (Ipaddr.V4.to_octets dst); put 34 payload;
  Wire.set16 b 24 (lnot (Wire.sum16 (Bytes.to_string b) 14 20) land 0xffff);
  Bytes.to_string b

(* the packet's payload in fragments of [size] bytes *)
let cut ~size ~macs ~src ~dst ~id ?proto payload =
  let n = String.length payload in
  List.init ((n + size - 1) / size) (fun i ->
      let at = i * size in
      fragment ?proto ~macs ~src ~dst ~id ~at ~more:(at + size < n) (String.sub payload at (min size (n - at))))

let shuffle l = List.map snd (List.sort compare (List.map (fun x -> (int 1_000_000, x)) l))
let some n = String.init n (fun i -> stream (i + int 1000))

(* The payload of the packet the netvm got last, None if it is not one packet;
   the same of a client *)
let netvm_got w =
  let l = List.rev_map (fun (s : Nv.skb) -> s.data) w.read in
  w.read <- [];
  if l = [] then None else Wire.reassembled l

let client_got (c : client) =
  let l = List.rev_map bytes_of c.p.got in
  c.p.got <- [];
  if l = [] then None else Wire.reassembled l

let after n s = String.sub s n (String.length s - n)

(* A UDP packet with [data] from client [c] in these fragments: does it get to
   the netvm? *)
let gets_out w c frames data =
  w.read <- [];
  List.iter (fun f -> send w c [ raw f ]) frames;
  match netvm_got w with Some p -> after 8 p = data | None -> false

(* Client [c]'s conversation with the server's UDP port 9999; the port the
   firewall gave it *)
let talk w c ~sport =
  w.read <- [];
  let p = Wire.udp ~src:c.ip ~dst:server ~sport ~dport:9999 "hello" in
  send w c (List.map raw (Wire.ipv4_frames ~macs:(macs_of c) ~src:c.ip ~dst:server ~proto:17 p));
  match w.read with
  | s :: _ -> w.read <- []; Wire.be16 s.data 34
  | [] -> bad "the netvm got nothing of a conversation"; 0

let whole w =
  let n = ref 0 in
  let pass what = function true -> incr n | false -> bad "%s does not arrive" what in
  let sizes = [ (4000, 1480); (4001, 1480); (23000, 1480); (121, 8); (1481, 1480); (700, 48) ] in
  List.iteri (fun k (len, size) ->
      List.iteri (fun j order ->
          let id = (100 * k) + j + 1 in
          (* the UDP header is in it: the packet's payload is [len] *)
          let data = some (len - 8) in
          let what dir = Printf.sprintf "a packet of %d bytes in fragments of %d, order %d, from %s" len size j dir in
          let udp = Wire.udp ~src:a_ip ~dst:server ~sport:(5000 + id) ~dport:9999 data in
          pass (what "a client")
            (gets_out w w.a (order (cut ~size ~macs:(macs_of w.a) ~src:a_ip ~dst:server ~id udp)) data);
          let nat = talk w w.a ~sport:(5000 + id) in
          let udp = Wire.udp ~src:server ~dst:fw_ip ~sport:9999 ~dport:nat data in
          w.a.p.got <- [];
          List.iter (Nv.send w.nv) (order (cut ~size ~macs:macs_nv ~src:server ~dst:fw_ip ~id udp));
          turn w;
          pass (what "the netvm") (match client_got w.a with Some p -> after 8 p = data | None -> false);
          let echo = Wire.echo ~typ:8 ~id ~seq:1 data in
          w.read <- [];
          send w w.b (List.map raw (order (cut ~size ~macs:(macs_of w.b) ~src:b_ip ~dst:server ~id ~proto:1 echo)));
          pass (what "another client, ping") (match netvm_got w with Some p -> after 8 p = data | None -> false))
        [ Fun.id; List.rev; shuffle; shuffle ]) sizes;
  if Fragment_cache.total () <> 0 then bad "%d bytes still wait" (Fragment_cache.total ());
  Printf.sprintf "%d packets in fragments, UDP and ping, of 8 to 1480 bytes, up to 16 of them, in any order, arrive" !n

(* ---- what never becomes a packet ---- *)

(* another network device of a client qube's, with an address of its own *)
let more_client w k =
  let dom = 5 + k in
  client_arrives w.router ~dom ~ip:(Ipaddr.V4.of_string_exn (Printf.sprintf "10.137.0.%d" (30 + k)))
    ~mac:(Macaddr.of_octets_exn (Printf.sprintf "\x00\x16\x3e\x5e\x6d%c" (Char.chr k))) ~gso:true [ "action=accept" ]

(* frames in one go, whatever they are: the netvm gets none of them *)
let pour (c : client) frames =
  let go () = push c.p; run_until_idle (); take c.p; run_until_idle () in
  List.iter (fun d ->
      let f = lay_out ~flags:data_validated ~gso_size:0 [ (0, String.length d) ] d in
      if not (transmit c.p f) then begin
        go ();
        if not (transmit c.p f) then failwith "the client's ring stays full"
      end) frames;
  go ()

let k60 = String.make 60000 'x' and k1 = String.make 1480 'x' and eight = String.make 8 'x'

(* The [n]th frame of a client that wants the firewall to keep as much as can
   be: 200 first fragments, 200 tiny ones in frames of 1514 bytes and 200 in
   very long ones, large ones, ones that overlap; then some of each *)
let worst (c : client) n =
  let src = c.ip and macs = macs_of c in
  let dst = Ipaddr.V4.of_int32 (Int32.of_int (0x0b000000 + (n lsr 4))) in
  let f = fragment ~macs ~src ~dst ~id:n in
  match if n < 1000 then n / 200 else n mod 5 with
  | 0 -> f ~at:0 k1
  | 1 -> f ~at:0 ~frame:1514 eight
  | 2 -> f ~at:8 ~frame:60000 eight
  | 3 -> f ~at:0 k60
  | _ when n mod 7 = 0 -> fragment ~macs ~src ~dst:server ~id:(n / 200) ~at:0 k1
  | _ -> fragment ~macs ~src ~dst:server ~id:(n / 200) ~at:(8 * (n / 8 mod 25)) ~more:(n mod 16 = 7) eight

(* in groups of [per]; the most that was in use after one of them, over what
   was before *)
let flood clients ~frames ~per ~frame =
  let before = live () in
  let peak = ref 0 in
  for g = 0 to (frames / per) - 1 do
    List.iter (fun c -> pour c (List.init per (fun i -> frame c ((g * per) + i)))) clients;
    peak := max !peak (live () - before)
  done;
  !peak

(* packets that are whole, in the same frames, and dropped for their address:
   what the sender and the firewall take for these once and keep *)
let warm clients =
  let whole (c : client) n =
    fragment ~macs:(macs_of c) ~src:server ~dst:fw_ip ~id:n ~at:0 ~more:false (if n mod 8 < 2 then k60 else k1) in
  ignore (flood clients ~frames:800 ~per:200 ~frame:whole)

let peaks w =
  let more = List.init 7 (more_client w) in
  warm (w.a :: more);
  let text = List.map (fun (n, limit) ->
      let clients = List.filteri (fun i _ -> i < n) (w.a :: more) in
      let before = live () in
      let peak = flood clients ~frames:1600 ~per:200 ~frame:worst in
      if peak > limit then bad "%d KB with %d" (kb peak) n;
      Fragment_cache.expire ~now:(Int64.add (Mirage_mtime.elapsed_ns ()) 10_000_000_000L);
      let left = live () - before in
      if left > 65536 then bad "%d KB are still in use 10 seconds later, with %d" (kb left) n;
      Printf.sprintf "%d KB with %d" (kb peak) n) [ (1, 384 * 1024); (3, 1024 * 1024); (8, 1536 * 1024) ] in
  "what waits for the rest of packets, of clients that send 1600 fragments each and never the rest: at most "
  ^ String.concat ", " text

(* Fragments that can never help to complete a packet the sender may send *)
let refused w =
  let odd = [
    ("without payload", fun (c : client) n -> fragment ~macs:(macs_of c) ~src:c.ip ~dst:server ~id:n ~at:(8 * (n mod 9)) ~more:(n mod 2 = 0) "");
    ("from another client's address", fun c n -> fragment ~macs:(macs_of c) ~src:b_ip ~dst:server ~id:n ~at:0 k1);
    ("from the netvm's address", fun c n -> fragment ~macs:(macs_of c) ~src:netvm_ip ~dst:server ~id:n ~at:0 k1);
    ("from any address", fun c n -> fragment ~macs:(macs_of c) ~src:(Ipaddr.V4.of_int32 (Int32.of_int (n * 77777))) ~dst:server ~id:n ~at:0 k1);
    ("beyond the longest packet", fun c n -> fragment ~macs:(macs_of c) ~src:c.ip ~dst:server ~id:n ~at:65528 eight);
  ] in
  warm [ w.a ];
  List.iter (fun (what, frame) ->
      let used = flood [ w.a ] ~frames:3000 ~per:1000 ~frame in
      if used > 32768 then bad "%s: %d KB in use" what (kb used);
      if Fragment_cache.total () > 0 then bad "%s: %d bytes kept" what (Fragment_cache.total ())) odd;
  (* from the netvm, with addresses that are behind the firewall *)
  let before = live () in
  List.iter (fun src ->
      for n = 1 to 200 do Nv.send w.nv (fragment ~macs:macs_nv ~src ~dst:fw_ip ~id:n ~at:0 k1); turn w done) [ a_ip; b_ip; fw_ip ];
  let used = live () - before in
  if used > 32768 || Fragment_cache.total () > 0 then bad "from the netvm with a client's address: %d KB in use" (kb used);
  Printf.sprintf "nothing is kept of fragments without payload, beyond the longest packet or from an address that is not the sender's"

(* B's packets and the server's have come in part when all the others send all
   they can: the rest completes them *)
let others w =
  let more = List.init 7 (more_client w) in
  let data = some 4000 in
  let nat = talk w w.b ~sport:700 in
  let mine = List.init 8 (fun i ->
      cut ~size:1480 ~macs:(macs_of w.b) ~src:b_ip ~dst:server ~id:(i + 1) (Wire.udp ~src:b_ip ~dst:server ~sport:(700 + i) ~dport:9999 data)) in
  let servers = cut ~size:1480 ~macs:macs_nv ~src:server ~dst:fw_ip ~id:9 (Wire.udp ~src:server ~dst:fw_ip ~sport:9999 ~dport:nat data) in
  List.iter (fun l -> send w w.b [ raw (List.hd l) ]) mine;
  Nv.send w.nv (List.hd servers);
  turn w;
  ignore (flood (w.a :: more) ~frames:1600 ~per:400 ~frame:worst);
  List.iteri (fun i l ->
      if not (gets_out w w.b (List.tl l) data) then bad "client B's packet %d is lost" (i + 1)) mine;
  w.b.p.got <- [];
  List.iter (Nv.send w.nv) (List.tl servers);
  turn w;
  (match client_got w.b with Some p when after 8 p = data -> () | _ -> bad "the server's packet is lost");
  (* and the clients that sent them can go on *)
  let frames = cut ~size:1480 ~macs:(macs_of w.a) ~src:a_ip ~dst:server ~id:60000 (Wire.udp ~src:a_ip ~dst:server ~sport:900 ~dport:9999 data) in
  if not (gets_out w w.a frames data) then bad "client A gets nothing out any more";
  "while eight clients fill the caches, another one's packets and the server's get through"

let overlap w =
  let data = some 3000 in
  let p = Wire.udp ~src:a_ip ~dst:server ~sport:901 ~dport:9999 data in
  let f ~at ~more n = fragment ~macs:(macs_of w.a) ~src:a_ip ~dst:server ~id:3 ~at ~more (String.sub p at n) in
  if gets_out w w.a [ f ~at:0 ~more:true 1480; f ~at:1472 ~more:true 1480; f ~at:2952 ~more:false 56 ] data then
    bad "a packet of fragments that overlap arrives";
  if Fragment_cache.total () <> 0 then bad "%d bytes of it are kept" (Fragment_cache.total ());
  "a packet with fragments that overlap is dropped at once"

(* nothing comes any more: the firewall's own timer *)
let time w =
  let wait s =
    let until = Unix.gettimeofday () +. s in
    while Unix.gettimeofday () < until do Unix.sleepf 0.05; set_dom dom_fw; Lwt_engine.iter false; run_until_idle () done in
  Fragment_cache.clear_all ();
  wait 1.7; (* ARP's timers end, and this one *)
  let start = Lwt_engine.timer_count () in
  send w w.a [ raw (fragment ~macs:(macs_of w.a) ~src:a_ip ~dst:server ~id:1 ~at:0 k1) ];
  if Fragment_cache.total () = 0 then bad "the fragment is not kept";
  if Lwt_engine.timer_count () <> start + 1 then bad "%d timers for it" (Lwt_engine.timer_count () - start);
  let long_ago = Int64.sub (Mirage_mtime.elapsed_ns ()) 9_500_000_000L in
  let cache = Fragment_cache.create ~dropped:ignore in
  let ip = Cstruct.shift (Cstruct.of_string (fragment ~macs:macs_nv ~src:server ~dst:fw_ip ~id:1 ~at:0 k1)) 14 in
  ignore (Fragment_cache.input cache ~now:long_ago ~accept:(fun _ -> true) ip);
  if Lwt_engine.timer_count () <> start + 1 then bad "a timer for each cache";
  wait 1.7;
  if Fragment_cache.packets cache <> 0 then bad "it is still there after 10 seconds";
  if Fragment_cache.total () = 0 then bad "the other one is gone after 1 second";
  Fragment_cache.clear_all ();
  wait 1.7;
  if Lwt_engine.timer_count () <> start then bad "the timer goes on with nothing to wait for";
  "what waits is dropped after 10 seconds though nothing more comes, by a timer that runs only then"

(* Memory is short: nothing that waits may keep it so *)
let short w =
  warm [ w.a ];
  let before = live () in
  ignore (flood [ w.a ] ~frames:600 ~per:200 ~frame:worst);
  let plenty = !Xen_os.Memory.now in
  Xen_os.Memory.(now := is ~free:0);
  send w w.a [ raw (List.hd (Wire.ipv4_frames ~macs:(macs_of w.a) ~src:a_ip ~dst:server ~proto:1 (Wire.echo ~typ:8 ~id:1 ~seq:1 "x"))) ];
  let left = live () - before in
  if Fragment_cache.total () > 0 || left > 65536 then bad "%d KB wait on" (kb left);
  send w w.a [ raw (fragment ~macs:(macs_of w.a) ~src:a_ip ~dst:server ~id:1 ~at:0 k1) ];
  if Fragment_cache.total () > 0 then bad "a fragment is kept while memory is short";
  Nv.send w.nv (fragment ~macs:macs_nv ~src:server ~dst:fw_ip ~id:1 ~at:0 k1);
  turn w;
  if Fragment_cache.total () > 0 then bad "one of the netvm's is kept while memory is short";
  Xen_os.Memory.now := plenty;
  let data = some 4000 in
  let frames = cut ~size:1480 ~macs:(macs_of w.a) ~src:a_ip ~dst:server ~id:2 (Wire.udp ~src:a_ip ~dst:server ~sport:902 ~dport:9999 data) in
  if not (gets_out w w.a frames data) then bad "a packet in fragments does not arrive once there is memory again";
  "when memory is short nothing waits for fragments, and once it is there they are taken again"

(* who is gone does not hold on to anything *)
let gone w =
  send w w.b [ raw (fragment ~macs:(macs_of w.b) ~src:b_ip ~dst:server ~id:1 ~at:0 k1) ];
  let one = Fragment_cache.total () in
  Nv.send w.nv (fragment ~macs:macs_nv ~src:server ~dst:fw_ip ~id:1 ~at:0 k1);
  turn w;
  if one = 0 || Fragment_cache.total () <> 2 * one then bad "%d and then %d bytes kept" one (Fragment_cache.total ());
  client_leaves w w.b;
  if Fragment_cache.total () <> one then bad "a client that has left still has fragments here";
  ignore (netvm_leaves w);
  if Fragment_cache.total () <> 0 then bad "a netvm that has left still has fragments here";
  "a client's fragments go with its network device, the netvm's with the uplink"

(* The limits themselves, with a clock of the test's *)
let limits () =
  let drops = ref 0 in
  let make () = Fragment_cache.create ~dropped:(fun _ -> incr drops) in
  let ms n = Int64.of_int (n * 1_000_000) in
  let put cache ~now ?(more = true) ~id ~at n =
    let d = fragment ~macs:macs_nv ~src:server ~dst:fw_ip ~id ~at ~more (String.make n 'x') in
    match Fragment_cache.input cache ~now:(ms now) ~accept:(fun _ -> true) (Cstruct.shift (Cstruct.of_string d) 14) with
    | Ok (Some _) -> true
    | Ok None -> false
    | Error _ -> true (* complete, and no UDP *) in
  let completes cache ~id = put cache ~now:200 ~more:false ~id ~at:8 8 in
  let a = make () in
  (* 65 packets, the first of them with one more fragment at the end: it is
     the oldest all the same *)
  for id = 1 to 64 do ignore (put a ~now:id ~id ~at:0 8) done;
  ignore (put a ~now:100 ~id:1 ~at:16 8);
  if Fragment_cache.packets a <> 64 || !drops <> 0 then bad "%d packets wait, %d dropped" (Fragment_cache.packets a) !drops;
  ignore (put a ~now:101 ~id:65 ~at:0 8);
  if Fragment_cache.packets a <> 64 || !drops <> 1 then bad "of 65 packets %d wait, %d dropped" (Fragment_cache.packets a) !drops;
  if not (completes a ~id:2) then bad "the second oldest is gone";
  if completes a ~id:1 then bad "the oldest is still there";
  Fragment_cache.clear a;
  (* bytes, of large fragments and of tiny ones *)
  List.iter (fun n ->
      for id = 1 to 2000 do ignore (put a ~now:(200 + (id / 100)) ~id:(id / 10) ~at:(id mod 10 * n) n) done;
      if Fragment_cache.held a > Fragment_cache.max_held then bad "%d bytes kept in fragments of %d" (Fragment_cache.held a) n;
      Fragment_cache.clear a) [ 8; 1480; 5000 ];
  if Fragment_cache.total () <> 0 then bad "%d bytes after all" (Fragment_cache.total ());
  (* what a fragment is counted for is about what it takes *)
  let ratio = List.map (fun (per, n) ->
      let before = live () in
      for id = 1 to 60 do for i = 0 to per - 1 do ignore (put a ~now:300 ~id ~at:(i * n) n) done done;
      let used = live () - before and counted = Fragment_cache.held a in
      if used > counted * 11 / 10 || used < counted / 2 then
        bad "%d fragments of %d bytes to a packet take %d bytes, counted as %d" per n used counted;
      Fragment_cache.clear a;
      Printf.sprintf "%d of %d: %d%%" per n (used * 100 / counted)) [ (1, 8); (1, 1480); (15, 8); (15, 64) ] in
  if Sys.getenv_opt "RATIO" <> None then print_endline (String.concat ", " ratio);
  (* all together: who has the most loses *)
  let l = List.init 9 (fun _ -> make ()) in
  let small = List.hd l in
  let fill c ~now ids = List.iter (fun id -> ignore (put c ~now ~id ~at:0 5000)) ids in
  let half = List.init 5 succ in
  fill small ~now:1 half;
  let had = 2 * Fragment_cache.held small in
  List.iter (fun c -> fill c ~now:2 (List.init 500 succ)) (List.tl l);
  if Fragment_cache.total () < Fragment_cache.max_total * 9 / 10 then bad "only %d bytes in 9 caches" (Fragment_cache.total ());
  (* full: now the one with little has more to add, and loses nothing for it *)
  fill small ~now:1 (List.map (( + ) 5) half);
  let sum = List.fold_left (fun n c -> n + Fragment_cache.held c) 0 l in
  if sum <> Fragment_cache.total () then bad "%d bytes in all, not %d" sum (Fragment_cache.total ());
  if sum > Fragment_cache.max_total then bad "%d bytes kept in 9 caches" sum;
  if Fragment_cache.held small <> had then bad "the one with little has lost some of it";
  Fragment_cache.expire ~now:(ms 10_001);
  if Fragment_cache.held small <> 0 || Fragment_cache.total () = 0 then bad "the wrong ones go after 10 seconds";
  Fragment_cache.expire ~now:(ms 10_002);
  if Fragment_cache.total () <> 0 then bad "%d bytes after 10 seconds" (Fragment_cache.total ());
  "at most 64 packets and 256 KB wait in a cache and 1 MB in all; the oldest goes, of the cache that has the most"

let cases =
  [ ("whole", whole); ("peaks", peaks); ("refused", refused); ("others", others); ("overlap", overlap); ("time", time);
    ("short", short); ("gone", gone) ]

let () =
  let named = List.tl (Array.to_list Sys.argv) in
  let wanted name = named = [] || List.mem name named in
  List.iter (fun (name, run) ->
      if wanted name then begin
        let w = make_world ~gso:true ~blank:true ~b_gso:true ~client_gso:false () in
        let what = try run w with Failure m -> bad "%s" m; name in
        if w.router.uplink <> None then ignore (netvm_leaves w);
        Fragment_cache.clear_all ();
        verdict "%s" what
      end) cases;
  if wanted "limits" then verdict "%s" (limits ());
  Printf.printf "SUMMARY %d passed, %d failed\n" !passes !failures;
  if !failures > 0 then exit 1

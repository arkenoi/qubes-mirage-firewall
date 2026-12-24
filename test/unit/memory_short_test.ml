(* A firewall that is short of memory. While memory_pressure.ml's check says
   so, no frame gets a buffer, whatever it is and whoever sent it: one made
   only to be dropped, of up to 64 KB, stays until a collection has freed it,
   and the next frames may have used up what is left by then. The neighbours
   get their slots back, and all goes on once there is memory again. The
   firewall with its neighbours: world.ml.

   memory_short_test.exe [CASE...]   those named only *)

open Linux_netfront
open World

let raw d = { d; gso = 0; blank = false; f = lay_out ~flags:data_validated ~gso_size:0 [ (0, String.length d) ] d }

let udp ~macs ~src ~dst ~sport ~dport n =
  List.hd (Wire.ipv4_frames ~macs ~src ~dst ~proto:17 (Wire.udp ~src ~dst ~sport ~dport (String.make n 'u')))

let ipv6 (dst, src) = Macaddr.to_octets dst ^ Macaddr.to_octets src ^ "\x86\xdd\x60" ^ String.make 1400 '\000'

let arp ~ip ~mac = arp_request ~mac ~ip ()

(* a frame of each kind a client sends *)
let clients_frames fl =
  let macs = (mac_fcb, mac_a) in
  [ ("a segment of a connection", fun () -> linux (data fl 1400));
    ("64 KB of a connection in one frame", fun () -> aggregate ~gso:1448 fl 65000);
    ("a segment with a FIN", fun () -> linux (data ~flags:0x11 fl 1400));
    ("a datagram", fun () -> raw (udp ~macs ~src:a_ip ~dst:server ~sport:7000 ~dport:9999 1400));
    ("a fragment", fun () ->
        raw (List.hd (Wire.ipv4_frames ~macs ~src:a_ip ~dst:server ~proto:17
                        (Wire.udp ~src:a_ip ~dst:server ~sport:7001 ~dport:9999 (String.make 4000 'u')))));
    ("another's source address", fun () -> raw (udp ~macs ~src:b_ip ~dst:server ~sport:7000 ~dport:9999 1400));
    ("a query of its own", fun () -> raw (arp ~ip:a_ip ~mac:mac_a));
    ("IPv6", fun () -> raw (ipv6 macs)) ]

(* and the netvm *)
let netvms_frames fl =
  let macs = (mac_fu, mac_nvb) in
  [ ("a segment of a connection", fun nv -> Nv.send nv (down fl 1400));
    ("64 KB of a connection in one frame", fun nv -> Nv.send ~gso_size:1448 nv (down fl 65000));
    ("a datagram for nobody", fun nv -> Nv.send nv (udp ~macs ~src:server ~dst:fw_ip ~sport:9999 ~dport:4 1400));
    ("a query of its own", fun nv -> Nv.send nv (arp_request ()));
    ("IPv6", fun nv -> Nv.send nv (ipv6 macs)) ]

let short_while f =
  let plenty = !Xen_os.Memory.now in
  Xen_os.Memory.(now := is ~free:0);
  Fun.protect f ~finally:(fun () -> Xen_os.Memory.now := plenty)

let n = 30

(* [send] a frame [n] times, first while memory is short, then with enough
   of it: the buffers and what came of the frames *)
let both what ~send ~slots_out =
  let drops = !Memory_pressure.critical_drops in
  let (buffers, bytes) = Buffers.made (fun () -> short_while (fun () -> for _ = 1 to n do send () done)) in
  let drops = !Memory_pressure.critical_drops - drops in
  if buffers > 0 then bad "%s: %d buffers of %d KB for %d frames" what buffers (bytes / 1024) n;
  if drops <> n then bad "%s: %d of %d frames counted as dropped" what drops n;
  if slots_out () > 0 then bad "%s: %d slots not answered" what (slots_out ());
  fst (Buffers.made (fun () -> for _ = 1 to n do send () done))

let from_clients w =
  let fl = to_server w ~sport:40000 in
  let out () = Hashtbl.length w.a.p.tx_ref + w.a.p.descriptors in
  let made = List.map (fun (what, frame) ->
      let frame = frame () in
      w.read <- []; w.a.p.got <- [];
      let passed = ref 0 in
      let send () =
        send w w.a [ frame ];
        let refused, wrong = List.partition (String.ends_with ~suffix:"answered -1") w.a.p.tx_errors in
        if wrong <> [] then bad "%s: %s" what (String.concat "; " wrong);
        if refused = [] then incr passed;
        w.a.p.tx_errors <- [] in
      let made = both what ~send ~slots_out:out in
      if !passed <> n then bad "%s: %d of %d are taken once there is memory" what !passed n;
      made) (clients_frames fl) in
  let sum = List.fold_left ( + ) 0 made in
  if sum < List.length made * n then bad "only %d buffers with enough memory" sum;
  w.read <- [];
  send w w.a [ linux (data fl 1000) ];
  if List.length w.read <> 1 then bad "the connection does not go on";
  Printf.sprintf "%d kinds of frames of a client's, %d each: no buffer for any while memory is short, %d with enough"
    (List.length made) n sum

let from_the_netvm w =
  let fl = to_server w ~sport:40001 in
  let posted = Nv.posted w.nv in
  let made = List.map (fun (what, send) ->
      w.a.p.got <- []; w.read <- [];
      let send () = send w.nv; turn w in
      both what ~send ~slots_out:(fun () -> posted - Nv.posted w.nv)) (netvms_frames fl) in
  let sum = List.fold_left ( + ) 0 made in
  w.a.p.got <- [];
  Nv.send w.nv (down fl 1000);
  turn w;
  if List.length w.a.p.got <> 1 then bad "the connection does not go on";
  Printf.sprintf "%d kinds of frames of the netvm's, %d each: no buffer for any while memory is short, %d with enough"
    (List.length made) n sum

(* what is dropped goes nowhere *)
let nothing_passes w =
  let fl = to_server w ~sport:40002 in
  w.read <- []; w.a.p.got <- [];
  short_while (fun () ->
      List.iter (fun (_, frame) -> send w w.a [ frame () ]) (clients_frames fl);
      List.iter (fun (_, send) -> send w.nv; turn w) (netvms_frames fl));
  if w.read <> [] then bad "the netvm gets %d frames" (List.length w.read);
  if w.a.p.got <> [] then bad "the client gets %d frames" (List.length w.a.p.got);
  w.a.p.tx_errors <- [];
  if Fragment_cache.total () > 0 then bad "a fragment is kept";
  "nothing is forwarded or answered while memory is short"

(* short begins where a fifth of the heap is free *)
let where_it_begins w =
  let fl = to_server w ~sport:40003 in
  let plenty = !Xen_os.Memory.now in
  let passes free =
    (* behind the longest pause after a collection *)
    let from = Int64.add (Mirage_mtime.elapsed_ns ()) 110_000_000L in
    while Mirage_mtime.elapsed_ns () < from do () done;
    Xen_os.Memory.(now := is ~free);
    w.read <- [];
    Fun.protect (fun () -> send w w.a [ linux (data fl 1000) ]) ~finally:(fun () -> Xen_os.Memory.now := plenty);
    w.read <> [] in
  let percent n = n * (plenty.heap_words / 100) in
  if passes (percent 19) then bad "a frame passes with 19 percent free";
  if not (passes (percent 21)) then bad "none passes with 21 percent free";
  "a frame passes with 21 percent of the heap free, none with 19"

let cases =
  [ ("clients", from_clients); ("netvm", from_the_netvm); ("nothing", nothing_passes); ("limit", where_it_begins) ]

let () =
  let named = List.tl (Array.to_list Sys.argv) in
  List.iter (fun (name, run) ->
      if named = [] || List.mem name named then begin
        let w = make_world ~gso:true ~blank:true ~b_gso:true ~client_gso:true () in
        let what = try run w with Failure m -> bad "%s" m; name in
        ignore (netvm_leaves w);
        Fragment_cache.clear_all ();
        verdict "%s" what
      end) cases;
  Printf.printf "SUMMARY %d passed, %d failed\n" !passes !failures;
  if !failures > 0 then exit 1

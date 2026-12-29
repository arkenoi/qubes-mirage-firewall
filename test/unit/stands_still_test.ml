(* Clients that take nothing (paused, or hanging) and the memory in which
   frames wait for all clients (mirage-net-xen's Waiting): what is left for
   the next client, and when they lose what they hold. The test makes the time
   pass (sim_time.ml). *)

module N = Dispatcher.Netif
module P = Linux_netfront
module St = Xen_os.Stats

let failures = ref 0
let check name ok =
  Printf.printf "%s %s\n%!" (if ok then "PASS" else "FAIL") name;
  if not ok then incr failures

let mac = Macaddr.of_string_exn
let dom_fw = 1
let drain = Domains.run_until_idle
let pass s = Sim_time.pass ~idle:drain s
let held () = !Netif.Totals.waiting
let dropped () = !Netif.Totals.waiting_dropped

let mb = 1024 * 1024
let least = 2 * (69632 + 256) (* two frames of 64 KB, in whole pages *)

let last = ref 1

(* a client that posts no receive request until it is told to *)
let client () =
  incr last;
  let p = P.create ~dom:!last ~level:0 in
  St.current := dom_fw;
  p, P.now (N.test_back_rings ~peer_takes_csum_blank:false ~domid:!last ~device_id:0
              ~frontend_mac:(mac "00:16:3e:5e:6c:14") ~mac:(mac "fe:ff:ff:ff:ff:ff") ~mtu:1500
              ~tx_ring_ref:(Int32.of_int p.P.tx_gref) ~rx_ring_ref:(Int32.of_int p.P.rx_gref)
              ~event_channel:(string_of_int p.P.port) ~peer_accepts_gso_v4:false ())

(* frames of 768 bytes, which take 1,024, with their numbers in them: how much
   of the memory they take, and how many frames are dropped, anybody's *)
let number = ref 0
let writes (_, fc) n =
  St.current := dom_fw;
  let h = held () and d = dropped () in
  for _ = 1 to n do
    incr number;
    let s = Printf.sprintf "%-768d" !number in
    match Lwt.poll (N.write_csum fc ~csum:Netif.Csum.none ~gso_size:0 ~size:768 (fun b -> Cstruct.blit_from_string s 0 b 0 768; 768)) with
    | Some (Ok ()) -> ()
    | _ -> check "a writer hears of it" false
  done;
  (held () - h, dropped () - d)

(* it posts [n] requests and takes what comes: the frames' numbers *)
let takes (p, _) n =
  let posted = Array.fold_left (fun n r -> if r = None then n else n + 1) 0 p.P.rx_ref in
  P.refill { p with P.level = posted + n };
  drain ();
  P.take p;
  let l = List.rev_map (fun f -> int_of_string (String.trim (P.bytes_of f))) p.P.got in
  p.P.got <- [];
  St.current := dom_fw;
  l

let from n k = List.init k (fun i -> n + i)
let close = List.iter (fun (_, fc) -> St.current := dom_fw; N.test_close fc; drain ())
let kb n = Printf.sprintf "%d KB" (n / 1024)

(* whatever others hold, there is room for two frames of 64 KB *)
let the_least () =
  let still = List.init 12 (fun _ -> client ()) in
  let each = List.map (fun c -> fst (writes c 1100)) still in
  let total = held () in
  check (Printf.sprintf "twelve clients that take nothing hold %s: at least 136 KB each, and %s in all"
           (String.concat ", " (List.map kb each)) (kb total))
    (List.for_all (fun h -> h > least - 1024 && h <= mb) each && total <= (4 * mb) + (12 * least));
  let next = client () in
  let h, d = writes next 200 in
  check (Printf.sprintf "of 200 frames for the next one %s are kept, and %d dropped" (kb h) d)
    (h > least - 1024 && h <= least && d = 200 - (h / 1024));
  let first = !number - 199 in
  let got = takes next 136 in
  check "it gets those, in order" (got = from first 136);
  close (next :: still);
  check (Printf.sprintf "%d bytes are held when all have gone" (held ())) (held () = 0)

(* the memory of one that takes nothing goes to who needs it, after 5 s *)
let after_5_s () =
  let still = List.init 5 (fun _ -> client ()) in
  List.iter (fun c -> ignore (writes c 1100); pass 0.01) still;
  let before = held () in
  let next = client () in
  ignore (writes next 200);
  pass 4.9;
  let h, d = writes next 100 in
  check "4.9 s later there is no more room" (h = 0 && d = 100);
  pass 0.2;
  check "5.1 s later nobody has lost anything yet" (held () - before <= least && held () >= before);
  let d0 = dropped () in
  let n = !number + 1 in
  let mine = 136 in
  ignore (writes next 1000);
  check (Printf.sprintf "with the next frame that finds no room the first two of them lose what they hold, and it is counted: %d frames; held in all: %s"
           (dropped () - d0) (kb (held ())))
    (held () = before - (2 * mb) + mb && dropped () - d0 = 2048 + 1000 - (1024 - mine));
  check "that one gets its frames in order" (
    let got = takes next 1024 in
    let tail = List.filteri (fun i _ -> i >= mine) got in
    (* its ring holds 256 requests *)
    List.length got <= 256 && tail = from n (List.length tail) && tail <> []);
  (* one that lost its frames wakes up *)
  let c = List.hd still in
  let n = !number + 1 in
  check "one that comes back gets nothing old" (takes c 5 = []);
  let h, _ = writes c 20 in
  drain ();
  let got = takes c 0 in
  let more = takes c 30 in
  check (Printf.sprintf "and what comes from then on: %d at once, %d when it posts more requests (%s waited)"
           (List.length got) (List.length more) (kb h))
    (got = from n 5 && more = from (n + 5) 15);
  close (next :: still);
  check (Printf.sprintf "%d bytes are held when all have gone" (held ())) (held () = 0)

(* a slow client is not one that stands still *)
let slow () =
  let slow = client () and still = List.init 5 (fun _ -> client ()) in
  ignore (writes slow 1100);
  List.iter (fun c -> ignore (writes c 1100)) still;
  let n = !number - (6 * 1100) + 1 in
  let got = List.concat (List.init 4 (fun _ -> pass 4.; takes slow 1)) in
  let next = client () in
  ignore (writes next 1100);
  let first = !number - 1099 in
  check (Printf.sprintf "one that takes a frame every 4 s keeps the others: %s are held" (kb (held ())))
    (got = from n 4 && held () <= 4 * mb && takes next 256 = from first 256 && takes slow 3 = from (n + 4) 3);
  close (slow :: next :: still);
  check (Printf.sprintf "%d bytes are held when all have gone" (held ())) (held () = 0)

(* nobody loses frames for a frame that is dropped as well, and no more than
   it takes are dropped: those of the one that has stood longest *)
let no_more_than_needed () =
  let p = client () in
  ignore (writes p 1100);
  pass 6.;
  let fresh = List.init 40 (fun _ -> client ()) in
  List.iter (fun c -> ignore (writes c 136)) fresh;
  let before = held () in
  let h, d = writes (List.hd fresh) 1 in
  check (Printf.sprintf "%s are held, 1 MB of it by one that stands still: it would not be enough, and stays" (kb before))
    (h = 0 && d = 1);
  close (p :: fresh);
  let old = List.init 4 (fun _ -> let c = client () in ignore (writes c 1100); pass 1.; c) in
  let before = held () in
  pass 5.;
  let next = client () in
  let h, d = writes next 1024 in
  let left = List.map (fun c -> List.length (takes c 256)) old in
  check (Printf.sprintf "of four that stand still (%s) the first two lose their frames, the others none: %s"
           (kb before) (String.concat ", " (List.map string_of_int left)))
    (h = - mb && d = 2048 && left = [ 0; 0; 256; 256 ]);
  close (next :: old);
  check (Printf.sprintf "%d bytes are held when all have gone" (held ())) (held () = 0)

(* one that lost its frames does not fill the same room again *)
let not_again () =
  let still = List.init 5 (fun _ -> client ()) in
  List.iter (fun c -> ignore (writes c 1100)) still;
  pass 6.;
  let next = client () in
  ignore (writes next 1024);
  Netif.Totals.drop_standing ();
  let again = List.map (fun c -> fst (writes c 1100)) still in
  check (Printf.sprintf "five that lost their frames can have %s then" (String.concat ", " (List.map kb again)))
    (List.for_all (fun h -> h > 0 && h <= least) again);
  let c = List.hd still in
  let got = List.length (takes c 1) in
  let h, _ = writes c 1100 in
  check (Printf.sprintf "and one that has taken %d of them, %s more" got (kb h)) (got = 1 && h > mb - least - 2048);
  close (next :: still);
  check (Printf.sprintf "%d bytes are held when all have gone" (held ())) (held () = 0)

(* no frame is taken in while memory is short, so none can ask for the room *)
let memory_short () =
  let still = List.init 12 (fun _ -> client ()) in
  List.iter (fun c -> ignore (writes c 1100)) still;
  let awake = client () in
  pass 4.;
  let before = held () in
  let plenty = !Xen_os.Memory.now in
  Xen_os.Memory.(now := is ~free:0);
  pass 0.2;
  let ok = Dispatcher.has_memory () in
  check "memory is short: what has waited for 4 s stays" (not ok && held () = before);
  ignore (writes awake 10);
  pass 1.;
  ignore (Dispatcher.has_memory ());
  check (Printf.sprintf "after 5 s it goes: %s, then %s" (kb before) (kb (held ()))) (held () = 10 * 1024);
  Xen_os.Memory.now := plenty;
  pass 0.2;
  check "with memory again, frames are taken in" (Dispatcher.has_memory ());
  close (awake :: still);
  check (Printf.sprintf "%d bytes are held when all have gone" (held ())) (held () = 0)

let () =
  the_least ();
  after_5_s ();
  slow ();
  no_more_than_needed ();
  not_again ();
  memory_short ();
  exit (if !failures = 0 then 0 else 1)

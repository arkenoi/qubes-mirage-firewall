(* The xenstore client (ocaml-xenstore's Xs_client_lwt, as patched in
   duniverse/), against a xenstored in memory: what a watch event leaves in
   memory. A client qube can write its frontend's state as often as it likes,
   and the firewall watches it for as long as the client is there. *)

module P = Xs_protocol

let failures = ref 0
let check name ok =
  Printf.printf "%s %s\n%!" (if ok then "PASS" else "FAIL") name;
  if not ok then incr failures

let settle () =
  let rec go n = if n = 0 then Lwt.return_unit else Lwt.bind (Lwt.pause ()) (fun () -> go (n - 1)) in
  Lwt_main.run (go 50)

(* what the frontend's state reads as *)
let state = ref "4"

(* xenstored: one connection, watches and one value *)
module Xs_io = struct
  type 'a t = 'a Lwt.t

  let return = Lwt.return
  let ( >>= ) = Lwt.bind

  type backend = [ `xen | `unix ]

  let backend = `unix

  type channel = {
    inbuf : Buffer.t;
    mutable inpos : int;
    cond : unit Lwt_condition.t;
    mutable parser : P.Parser.parse;
    mutable watches : (string * string) list;
    mutable last : int32;
    mutable transactions : int32 list; (* the open ones *)
    mutable ends : bool list; (* the others: carried out, or not *)
  }

  let the =
    { inbuf = Buffer.create 4096; inpos = 0; cond = Lwt_condition.create ();
      parser = P.Parser.start (); watches = []; last = 0l; transactions = []; ends = [] }

  let create () = Lwt.return the
  let destroy _ = Lwt.return ()

  let push pkt =
    Buffer.add_bytes the.inbuf (P.to_bytes pkt);
    Lwt_condition.broadcast the.cond ()

  let rec read c buf ofs len =
    let avail = Buffer.length c.inbuf - c.inpos in
    if avail = 0 then Lwt.bind (Lwt_condition.wait c.cond) (fun () -> read c buf ofs len)
    else begin
      let n = min avail len in
      Buffer.blit c.inbuf c.inpos buf ofs n;
      c.inpos <- c.inpos + n;
      if c.inpos = Buffer.length c.inbuf then (Buffer.clear c.inbuf; c.inpos <- 0);
      Lwt.return n
    end

  let handle pkt =
    let tid = P.get_tid pkt and rid = P.get_rid pkt in
    let reply p = push (P.Response.print p tid rid) in
    match P.Request.parse pkt with
    | Some (P.Request.PathOp (_, P.Request.Read)) -> reply (P.Response.Read !state)
    | Some (P.Request.Watch (path, token)) ->
        the.watches <- (path, token) :: the.watches;
        reply P.Response.Watch;
        push (P.Response.print (P.Response.Watchevent (path, token)) 0l 0l)
    | Some (P.Request.Unwatch (path, token)) ->
        the.watches <- List.filter (fun w -> w <> (path, token)) the.watches;
        reply P.Response.Unwatch
    | Some P.Request.Transaction_start ->
        the.last <- Int32.succ the.last;
        the.transactions <- the.last :: the.transactions;
        reply (P.Response.Transaction_start the.last)
    | Some (P.Request.Transaction_end commit) ->
        the.transactions <- List.filter (( <> ) tid) the.transactions;
        the.ends <- commit :: the.ends;
        reply P.Response.Transaction_end
    | _ -> reply (P.Response.Error "EINVAL")

  let write c buf ofs len =
    let rec feed s =
      if s <> "" then
        match P.Parser.state c.parser with
        | P.Parser.Need_more_data n ->
            let k = min n (String.length s) in
            c.parser <- P.Parser.input c.parser (String.sub s 0 k);
            (match P.Parser.state c.parser with
             | P.Parser.Packet p -> c.parser <- P.Parser.start (); handle p
             | _ -> ());
            feed (String.sub s k (String.length s - k))
        | P.Parser.Packet p -> c.parser <- P.Parser.start (); handle p; feed s
        | _ -> failwith "parser"
    in
    feed (Bytes.sub_string buf ofs len);
    Lwt.return ()
end

module Xc = Xs_client_lwt.Client (Xs_io)

let path = "/local/domain/7/device/vif/0/state"
let event token = Xs_io.push (P.Response.print (P.Response.Watchevent (path, token)) 0l 0l)

(* mirage-net-xen's wait for a client's frontend to close: every other state
   is Eagain, and the wait goes on *)
let wait_closed c =
  Xc.wait c (fun h ->
      Lwt.bind (Xc.read h path) (fun st -> if st = "6" then Lwt.return () else Lwt.fail P.Eagain))

let live () =
  Gc.full_major (); Gc.full_major ();
  (Gc.stat ()).Gc.live_words * (Sys.word_size / 8)

let () =
  let c = Lwt_main.run (Xc.make ()) in
  let w = wait_closed c in
  settle ();
  let token = match Xs_io.the.watches with [ _, t ] -> t | _ -> failwith "not one watch" in
  let base = live () in
  let n = 20_000 in
  for _ = 1 to n do
    event token;
    event "999:stale";
    settle ()
  done;
  let kept = live () - base in
  check (Printf.sprintf "xenstore: %d watch events, and as many for a watch that is no more, leave nothing in memory (%d bytes, %.1f an event)"
           n kept (float kept /. float (2 * n)))
    (kept < 65536);
  state := "6";
  event token;
  settle ();
  check "xenstore: the wait that got them all still ends when the frontend closes, and gives its watch back"
    (Lwt.state w = Lwt.Return () && Xs_io.the.watches = []);
  (* what a device that is torn down does with its wait *)
  state := "3";
  let w = wait_closed c in
  settle ();
  let watched = List.length Xs_io.the.watches in
  Lwt.cancel w;
  settle ();
  check "xenstore: a wait that is cancelled gives its watch back too"
    (watched = 1 && Xs_io.the.watches = [] && Lwt.state w = Lwt.Fail Lwt.Canceled);
  (* xenstored keeps a transaction open until it is told of its end, and refuses
     a domain that has ten of them the next *)
  let transaction body =
    Xs_io.the.ends <- [];
    let t = Lwt.catch (fun () -> Xc.transaction c body) Lwt.fail in
    settle ();
    Lwt.cancel t; (* nothing to one that has ended *)
    settle ();
    (Lwt.state t, Xs_io.the.ends, List.length Xs_io.the.transactions) in
  let read h = Xc.read h path in
  check "xenstore: a transaction is carried out" (transaction read = (Lwt.Return "3", [ true ], 0));
  check "xenstore: one whose body fails is ended, not carried out"
    (transaction (fun h -> Lwt.bind (read h) (fun _ -> Lwt.fail Exit)) = (Lwt.Fail Exit, [ false ], 0));
  check "xenstore: and one whose body raises" (transaction (fun _ -> raise Exit) = (Lwt.Fail Exit, [ false ], 0));
  check "xenstore: and one that is given up"
    (transaction (fun h -> Lwt.bind (read h) (fun _ -> fst (Lwt.task ()))) = (Lwt.Fail Lwt.Canceled, [ false ], 0));
  exit (if !failures = 0 then 0 else 1)

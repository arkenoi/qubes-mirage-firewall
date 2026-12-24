(* Copyright (C) 2015, Thomas Leonard <thomas.leonard@unikernel.com>
   See the README file for details. *)

(** General utility functions. *)

(** A log line for something that can happen for every packet: at most one
    a minute, with how many were left out since. *)
type limited = { mutable next : int64; mutable suppressed : int }

(** The same for all that one neighbour can cause: a line a minute for each
    [kind], so that what is frequent and harmless does not hide the rest. The
    kinds are the few that the code names, and the numbers of a client's rules
    whose name does not resolve: with very many of those, whatever comes after
    the first 64 kinds shares one line a minute (see [of_kind]). *)
type drops = (string, limited) Hashtbl.t

(** An Ethernet interface. *)
class type interface = object
  method my_mac : Macaddr.t

  (* [size] excludes the ethernet header, and must not exceed
     [max_frame_size]. Above the MTU, only for TCP, the peer segments the
     frame, at the sender's [gso_size] if given, else at what the link
     carries. [csum] (one of Netif.Csum, needs [size]): what the peer is told
     about the TCP or UDP checksum. *)
  method writev :
    ?size:int -> ?gso_size:int -> ?csum:int -> Ethernet.Packet.proto -> (Cstruct.t -> int) ->
    unit Lwt.t

  (* The largest frame this interface carries in one piece, ethernet header
     included, unlike [mtu] and [writev]'s [size]. *)
  method max_frame_size : int

  (* The largest frame, ethernet header included, [write_ipv4] sends with a
     GSO descriptor (Netif.max_gso_frame), 0 if the peer takes none: the
     uplink's are not [writev]'s to send. *)
  method max_gso_frame : int
  method mtu : int
  method my_ip : Ipaddr.V4.t
  method other_ip : Ipaddr.V4.t

  (* [write_ipv4 ~csum ~gso_size ~len ip] sends the first [len] bytes of
     [ip], an IPv4 packet, in a frame of its own, telling the peer [csum] about its TCP or UDP
     checksum (one of Netif.Csum) and, if not 0, the sender's GSO segment
     size. [Netif.Csum.blank] needs [takes_csum_blank], or [takes_gso_blank]
     for a frame that goes with a descriptor. *)
  method write_ipv4 : csum:int -> gso_size:int -> len:int -> Cstruct.t -> unit Lwt.t

  (* Whether the peer takes a packet whose checksum is left blank
     (Netif.peer_takes_csum_blank). *)
  method takes_csum_blank : bool

  (* The same of an aggregated TCP packet, whose segments the peer has to
     give their checksums anyway. *)
  method takes_gso_blank : bool

  (* The log lines about what the neighbour sends, or cannot be sent. A
     client's are of this connection: one that connects its device again has a
     line of each kind again. *)
  method drops : drops
end

let limited () = { next = 0L; suppressed = 0 }

(** [limited_log t ~now f] calls [f suppressed] if a minute has passed since
    it last did, where [suppressed] is how many calls it skipped meanwhile. *)
let limited_log t ~now f =
  if now >= t.next then (
    f t.suppressed;
    t.suppressed <- 0;
    t.next <- Int64.add now 60_000_000_000L)
  else t.suppressed <- t.suppressed + 1

let drops () : drops = Hashtbl.create 7

let rec of_kind (drops : drops) kind =
  match Hashtbl.find_opt drops kind with
  | Some t -> t
  | None when Hashtbl.length drops >= 64 && kind <> "" ->
      of_kind drops "" (* bound: more kinds than that share one *)
  | None ->
      let t = limited () in
      Hashtbl.add drops kind t;
      t

(** A packet as a log line names it: who, to whom, and how long. Not
    [Nat_packet.pp], which adds a hex dump of what the packet carries: that
    takes a hundred times as long as forwarding it. *)
let pp_packet f packet =
  let (`IPv4 ({ Ipv4_packet.src; dst; _ }, transport)) = packet in
  let ports f (src_port, dst_port) =
    Fmt.pf f "%a:%d to %a:%d" Ipaddr.V4.pp src src_port Ipaddr.V4.pp dst dst_port
  in
  (match transport with
  | `TCP ({ Tcp.Tcp_packet.src_port; dst_port; _ }, _) -> Fmt.pf f "TCP from %a" ports (src_port, dst_port)
  | `UDP ({ Udp_packet.src_port; dst_port; _ }, _) -> Fmt.pf f "UDP from %a" ports (src_port, dst_port)
  | `ICMP ({ Icmpv4_packet.ty; code; _ }, _) ->
      Fmt.pf f "ICMP type %d code %d from %a to %a" (Icmpv4_wire.ty_to_int ty) code
        Ipaddr.V4.pp src Ipaddr.V4.pp dst);
  Fmt.pf f ", %d bytes" (Nat_packet.length packet)

(** Why [Nat_packet] could not read [packet], and what its IPv4 header says of
    it. The error's text is followed by a dump, from a new line on. *)
let pp_unreadable f (error, packet) =
  let text = Buffer.create 80 in
  let first_line =
    Format.make_formatter (Buffer.add_substring text) (fun () -> raise_notrace Exit)
  in
  (try Fmt.pf first_line "%a@?" Nat_packet.pp_error error with Exit -> ());
  Fmt.string f (String.trim (Buffer.contents text));
  if Cstruct.length packet >= Ipv4_wire.sizeof_ipv4 then
    let address at = Ipaddr.V4.of_int32 (Cstruct.BE.get_uint32 packet at) in
    Fmt.pf f " (protocol %d from %a to %a, %d bytes)" (Cstruct.get_uint8 packet 9)
      Ipaddr.V4.pp (address 12) Ipaddr.V4.pp (address 16) (Cstruct.length packet)

(** An Ethernet interface connected to a clientVM. *)
class type client_link = object
  inherit interface
  method other_mac : Macaddr.t
  method log_header : string (* For log messages *)
  method get_rules : Pf_qubes.Parse_qubes.rule list
  method set_rules : string Qubes.DB.KeyMap.t -> unit
end

(** An Ethernet header from [src]'s MAC address to [dst]'s with an IPv4 payload.
*)
let eth_header ethertype ~src ~dst =
  Ethernet.Packet.make_cstruct
    { Ethernet.Packet.source = src; destination = dst; ethertype }

let error fmt =
  let err s = Failure s in
  Printf.ksprintf err fmt

let or_raise msg pp = function
  | Ok x -> x
  | Error e -> failwith (Fmt.str "%s: %a" msg pp e)

let async_src = Logs.Src.create "async" ~doc:"Exceptions of detached threads"

(** What becomes of an exception that ends a detached thread ([Lwt.async]).
    Lwt's own hook prints it and exits, which cuts off every client for what
    one thread met. This one logs it, and that thread alone ends: whoever
    detaches a thread that traffic depends on has to see to its end himself.
    The same text is logged at most once a minute, so that what one client
    causes over and over does not hide the rest; when there are eight texts in a
    minute, further ones share a line. Out of memory still goes to [previous]. *)
let async_exception ~previous =
  let said = Hashtbl.create 8 and others = limited () in
  function
  | Out_of_memory -> previous Out_of_memory
  | ex ->
      let now = Mirage_mtime.elapsed_ns () and text = Printexc.to_string ex in
      if Hashtbl.length said >= 8 then
        Hashtbl.filter_map_inplace (fun _ t -> if now >= t.next then None else Some t) said;
      let line =
        match Hashtbl.find_opt said text with
        | Some line -> line
        | None when Hashtbl.length said >= 8 -> others
        | None ->
            let line = limited () in
            Hashtbl.add said text line;
            line
      in
      limited_log line ~now (fun suppressed ->
          Logs.err ~src:async_src (fun f ->
              f "a thread ended with %s (%d more since the last such line)"
                text suppressed))

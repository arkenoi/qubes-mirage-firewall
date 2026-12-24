(* Copyright (C) 2015, Thomas Leonard <thomas.leonard@unikernel.com>
   See the README file for details. *)

(** General utility functions. *)

(** An Ethernet interface. *)
class type interface = object
  method my_mac : Macaddr.t

  (* [size] excludes the ethernet header, and must not exceed
     [max_frame_size]. Above the MTU, only for TCP, the peer segments the
     frame, at the sender's [gso_size] if given, else at what the link
     carries. *)
  method writev :
    ?size:int -> ?gso_size:int -> Ethernet.Packet.proto -> (Cstruct.t -> int) -> unit Lwt.t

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
end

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

(** A log line for something that can happen for every packet: at most one
    a minute, with how many were left out since. *)
type limited = { mutable next : int64; mutable suppressed : int }

let limited () = { next = 0L; suppressed = 0 }

(** [limited_log t ~now f] calls [f suppressed] if a minute has passed since
    it last did, where [suppressed] is how many calls it skipped meanwhile. *)
let limited_log t ~now f =
  if now >= t.next then (
    f t.suppressed;
    t.suppressed <- 0;
    t.next <- Int64.add now 60_000_000_000L)
  else t.suppressed <- t.suppressed + 1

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

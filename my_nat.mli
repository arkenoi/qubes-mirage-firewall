(* Copyright (C) 2015, Thomas Leonard <thomas.leonard@unikernel.com>
   See the README file for details. *)

(* Abstract over NAT interface (todo: remove this) *)

type t
type action = [ `NAT | `Redirect of Mirage_nat.endpoint ]

val free_udp_port :
  t ->
  src:Ipaddr.V4.t ->
  dst:Ipaddr.V4.t ->
  dst_port:int ->
  int * (unit -> unit)

val dns_port : t -> int -> bool
val create : max_entries:int -> t
val remove_connections : t -> Ipaddr.V4.t -> unit

val translate :
  t ->
  Nat_packet.t ->
  (Nat_packet.t, [ `Untranslated | `TTL_exceeded ]) result
(** [translate t packet] is [packet] as the table's entry for its flow says.
    [`Untranslated]: there is none, so the packet may be a new flow's first.
    [`TTL_exceeded]: there is one, but the packet has no hop left. It is to be
    dropped, and never to be taken for a new flow's. *)

val add_nat_rule_and_translate :
  t ->
  xl_host:Ipaddr.V4.t ->
  action ->
  Nat_packet.t ->
  (Nat_packet.t, string) result
(** [add_nat_rule_and_translate t ~xl_host action packet] is [packet]
    translated by a new entry for its flow. A flow that has one keeps it, and
    with it its port. *)

val lookup_tcp :
  t ->
  Ipaddr.V4.t * Ipaddr.V4.t * (int * int) ->
  (Ipaddr.V4.t * Ipaddr.V4.t * (int * int)) option
(** [lookup_tcp t (src, dst, (src_port, dst_port))] is the NAT translation for
    a TCP packet on that channel, if any (see [Nat_table.lookup_tcp]). *)

val sizes : t -> int * int * int
(** Entries in the TCP, UDP and ICMP tables. *)

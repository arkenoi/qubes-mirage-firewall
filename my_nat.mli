(* Copyright (C) 2015, Thomas Leonard <thomas.leonard@unikernel.com>
   See the README file for details. *)

(* Abstract over NAT interface (todo: remove this) *)

type t

type side = Nat_table.side = Client | Uplink
(** Which side a packet comes from. *)

type action = [ `NAT | `Redirect of Mirage_nat.endpoint ]

val seed : string -> unit
(** [seed s], once at boot and before [create], with 40 random bytes that
    nobody else knows: 8 for the table's hash and the rest for the ports, which
    were the same ones in the same order after every boot otherwise. *)

val free_udp_port :
  t ->
  src:Ipaddr.V4.t ->
  dst:Ipaddr.V4.t ->
  dst_port:int ->
  int * (unit -> unit)
(** [free_udp_port t ~src ~dst ~dst_port] is a port for a query of the
    firewall's own, from [src] to the server [dst], and what gives it back. No
    connection to that server has it, and no new one gets it until then. *)

val dns_answer : t -> src:Ipaddr.V4.t -> src_port:int -> dst_port:int -> bool
(** Whether a UDP packet from the uplink can be the answer to such a query: it
    comes from where the query with the port [dst_port] went. *)

val create : max_entries:int -> t

val remove_connections : t -> Ipaddr.V4.t -> unit
(** Those of the client with that address. *)

val remove_connections_to : t -> Ipaddr.V4.t -> unit
(** Those of all clients to that address. *)

val translate :
  t ->
  from:side ->
  Nat_packet.t ->
  (Nat_packet.t, [ `Untranslated | `TTL_exceeded ]) result
(** [translate t ~from packet] is [packet] as the table's entry for its flow
    says. A client's packet has to be one of a flow of its address, and one of
    the uplink's an answer to such a flow. An ICMP error is about the flow of
    the packet it quotes; its sender stays its source.
    [`Untranslated]: there is none, so the packet may be a new flow's first.
    [`TTL_exceeded]: there is one, but the packet has no hop left. It is to be
    dropped, and never to be taken for a new flow's. *)

val add_nat_rule_and_translate :
  t ->
  xl_host:Ipaddr.V4.t ->
  action ->
  Nat_packet.t ->
  (Nat_packet.t, string) result
(** [add_nat_rule_and_translate t ~xl_host action packet] is a client's [packet]
    translated by a new entry for its flow. A flow that has one keeps it, and
    with it its port. *)

val lookup_tcp :
  t ->
  from:side ->
  Ipaddr.V4.t * Ipaddr.V4.t * (int * int) ->
  (Ipaddr.V4.t * Ipaddr.V4.t * (int * int)) option
(** [lookup_tcp t ~from (src, dst, (src_port, dst_port))] is the NAT translation for
    a TCP packet on that channel, if any (see [Nat_table.lookup_tcp]). *)

val sizes : t -> int * int * int
(** Entries in the TCP, UDP and ICMP tables. *)

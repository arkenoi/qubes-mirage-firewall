(** The NAT table (see nat_table.ml). *)

include Mirage_nat.S

val empty : tcp_size:int -> udp_size:int -> icmp_size:int -> t
(** [empty ~tcp_size ~udp_size ~icmp_size] is a fresh, empty table with the
    given limits on the number of entries (the least recently used are
    evicted). *)

val pp_summary : t Fmt.t

val lookup_tcp :
  t ->
  Ipaddr.V4.t * Ipaddr.V4.t * (int * int) ->
  (Ipaddr.V4.t * Ipaddr.V4.t * (int * int)) option
(** [lookup_tcp t (src, dst, (src_port, dst_port))] is the translation of a
    TCP packet on that channel, as [translate] would apply it, promoted like
    a [translate]. *)

val sizes : t -> int * int * int
(** Entries in the TCP, UDP and ICMP tables. *)

val hash_ports : Ipaddr.V4.t * Ipaddr.V4.t * (int * int) -> int
(** The TCP and UDP tables' hash, for the tests. *)

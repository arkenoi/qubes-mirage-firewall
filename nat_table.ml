(* The NAT table: mirage-nat's Mirage_nat_lru with its storage on Lru.M (a
   hash table and a doubly linked list) and a hash and equality for the
   table's keys, instead of Lru.F, a functional priority search queue
   ordered by Stdlib.compare whose promote copies a path of the tree on
   every packet. Lookups and promotes cost the same whatever the table
   holds, and allocate nothing. The semantics are Mirage_nat_lru's: the
   same entries are kept and the same least recently used ones evicted
   (test/unit/nat_test.ml checks it against Mirage_nat_lru). *)

type 'a channel = Ipaddr.V4.t * Ipaddr.V4.t * 'a

module W (T : sig type t end) = struct type t = T.t let weight _ = 1 end

let i32 x = Int32.to_int (Ipaddr.V4.to_int32 x) land 0xffff_ffff

module PortsH = struct
  type t = (Mirage_nat.port * Mirage_nat.port) channel
  let equal ((a1, b1, (c1, d1)) : t) ((a2, b2, (c2, d2)) : t) =
    c1 = c2 && d1 = d2 && Ipaddr.V4.compare a1 a2 = 0 && Ipaddr.V4.compare b1 b2 = 0
  (* Hashtbl picks a bucket from the hash's low bits, so every field has to
     reach them: Hashtbl.hash of an int is a full mix (MurmurHash3's
     finaliser), here of an address with its port in one int each. Mixing
     the fields with shifts and multiplications alone left the source port
     out of the low bits, and a client's connections to one server all fell
     into one bucket. *)
  let hash ((a, b, (c, d)) : t) =
    Hashtbl.hash (i32 a lor (c lsl 32)) lxor (Hashtbl.hash (i32 b lor (d lsl 32)) * 0x9e3779b1)
end
module IdH = struct
  type t = Cstruct.uint16 channel
  let equal ((a1, b1, c1) : t) ((a2, b2, c2) : t) =
    c1 = c2 && Ipaddr.V4.compare a1 a2 = 0 && Ipaddr.V4.compare b1 b2 = 0
  let hash ((a, b, c) : t) =
    Hashtbl.hash (i32 a lor (c lsl 32)) lxor (Hashtbl.hash (i32 b) * 0x9e3779b1)
end

module Port_cache = Lru.M.Make (PortsH) (W (PortsH))
module Id_cache = Lru.M.Make (IdH) (W (IdH))

module Storage = struct
  type t = {
    tcp_size : int; udp_size : int; icmp_size : int;
    mutable tcp : Port_cache.t; mutable udp : Port_cache.t; mutable icmp : Id_cache.t;
  }

  module Subtable (L : sig
      type transport_channel
      module LRU : Lru.M.S with type k = transport_channel channel and type v = transport_channel channel
      val table : t -> LRU.t
    end) = struct
    type transport_channel = L.transport_channel
    type nonrec channel = transport_channel channel
    let lookup t key =
      let table = L.table t in
      match L.LRU.find key table with
      | None -> None
      | Some _ as r -> L.LRU.promote key table; r
    let insert t mappings =
      let table = L.table t in
      match mappings with
      | [] -> Ok ()
      | m :: ms ->
        let known (src, _dst) = L.LRU.mem src table in
        let first_known = known m in
        if List.exists (fun x -> known x <> first_known) ms then Error `Overlap
        else (List.iter (fun (a, b) -> L.LRU.add a b table) mappings; L.LRU.trim table; Ok ())
    let delete t mappings = let table = L.table t in List.iter (fun m -> L.LRU.remove m table) mappings
    let pp f t = Fmt.pf f "%d/%d" (L.LRU.size t) (L.LRU.capacity t)
  end

  module TCP = Subtable (struct type transport_channel = Mirage_nat.port * Mirage_nat.port
      module LRU = Port_cache let table t = t.tcp end)
  module UDP = Subtable (struct type transport_channel = Mirage_nat.port * Mirage_nat.port
      module LRU = Port_cache let table t = t.udp end)
  module ICMP = Subtable (struct type transport_channel = Cstruct.uint16
      module LRU = Id_cache let table t = t.icmp end)

  let reset t =
    t.tcp <- Port_cache.create t.tcp_size; t.udp <- Port_cache.create t.udp_size;
    t.icmp <- Id_cache.create t.icmp_size

  let remove_connections t ip =
    let (=) a b = Ipaddr.V4.compare a b = 0 in
    let sweep fold remove f table =
      let doomed, freed = fold (fun ((src, _, _) as k) (src', _, data) (d, fr) ->
          if ip = src then (k :: d, f data :: fr)
          else if ip = src' then (k :: d, fr) else (d, fr)) ([], []) table in
      List.iter (fun k -> remove k table) doomed; List.rev freed in
    let tcp = sweep Port_cache.fold Port_cache.remove fst t.tcp in
    let udp = sweep Port_cache.fold Port_cache.remove fst t.udp in
    let icmp = sweep Id_cache.fold Id_cache.remove (fun x -> x) t.icmp in
    Mirage_nat.{ tcp; udp; icmp }

  let empty ~tcp_size ~udp_size ~icmp_size =
    { tcp_size; udp_size; icmp_size; tcp = Port_cache.create tcp_size;
      udp = Port_cache.create udp_size; icmp = Id_cache.create icmp_size }

  let pp_summary f t = Fmt.pf f "NAT{tcp:%a udp:%a icmp:%a}" TCP.pp t.tcp UDP.pp t.udp ICMP.pp t.icmp

  let is_port_free t protocol ~src ~dst ~src_port ~dst_port =
    not (match protocol with
        | `Tcp -> Port_cache.mem (src, dst, (src_port, dst_port)) t.tcp
        | `Udp -> Port_cache.mem (src, dst, (src_port, dst_port)) t.udp
        | `Icmp -> Id_cache.mem (src, dst, src_port) t.icmp)
end

include Nat_rewrite.Make (Storage)
let empty = Storage.empty
let pp_summary = Storage.pp_summary
let lookup_tcp t ch = Storage.TCP.lookup t ch

(* the keys' hashes, for the tests *)
let hash_ports = PortsH.hash

(* entries, for the log *)
let sizes t = Storage.(Port_cache.size t.tcp, Port_cache.size t.udp, Id_cache.size t.icmp)

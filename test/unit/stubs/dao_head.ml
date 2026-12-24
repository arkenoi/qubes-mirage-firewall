(* The firewall's Dao, without QubesDB and the watch for clients: db_root,
   read_rules, vif_detaching and finish_vif_removal are appended from ../dao.ml
   by the dune rule. *)
open Lwt.Infix

let src = Logs.Src.create "dao" ~doc:"QubesDB data access"
module Log = (val Logs.src_log src : Logs.LOG)

module ClientVif = struct
  type t = { domid : int; device_id : int }
  let pp f { domid; device_id } = Fmt.pf f "{domid=%d;device_id=%d}" domid device_id
  let compare = compare
end

module VifMap = struct
  include Map.Make (ClientVif)
  let find key t = try Some (find key t) with Not_found -> None
end

type network_config = {
  from_cmdline : bool;
  netvm_ip : Ipaddr.V4.t;
  our_ip : Ipaddr.V4.t;
  dns : Ipaddr.V4.t;
  dns2 : Ipaddr.V4.t;
}

let never () = fst (Lwt.wait ())
let vif_type _ = Lwt.return "vif"
(* a test says which vifs there are by calling this *)
let vifs_changed : (Ipaddr.V4.t VifMap.t -> unit Lwt.t) ref = ref (fun _ -> Lwt.return_unit)
let watch_clients fn = vifs_changed := fn; never ()
(* what a test says QubesDB has about our netvm *)
let network_config : network_config option ref = ref None
let read_network_config _ = match !network_config with Some c -> Lwt.return c | None -> never ()
let print_network_config _ = ()
let set_iptables_error _ _ = Lwt.return_unit


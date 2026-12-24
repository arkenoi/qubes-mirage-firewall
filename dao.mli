(* Copyright (C) 2015, Thomas Leonard <thomas.leonard@unikernel.com>
   See the README file for details. *)

(** Wrapper for XenStore and QubesDB databases. *)

module ClientVif : sig
  type t = { domid : int; device_id : int }

  val pp : t Fmt.t
end

module VifMap : sig
  include Map.S with type key = ClientVif.t

  val find : key -> 'a t -> 'a option
end

(* The backend's "type" for a vif ("vif", "vif_ioemu", or "?"). Logging only. *)
val vif_type : ClientVif.t -> string Lwt.t

val vif_detaching : ClientVif.t -> bool Lwt.t
(** [vif_detaching vif] is true once the toolstack has started removing [vif]:
    its backend's [online] key is 0, or its backend directory is gone. A guest
    that closes and reopens its device leaves [online] at 1. *)

val wait_vif_removed : ClientVif.t -> unit Lwt.t
(** Returns once {!vif_detaching} is true. A client can neither bring this
    about nor hold it up. Does not return when xenstore does not answer. *)

val finish_vif_removal : gone:(unit -> bool) -> ClientVif.t -> bool Lwt.t
(** [finish_vif_removal ~gone vif] completes the toolstack's removal of [vif]
    after its frontend has closed: it sets the backend's state to Closed and, a
    second later, removes the backend directory, which libxl waits for. True if
    the toolstack has made another vif in its place meanwhile, which is left
    alone. Once [gone ()], the vif was seen to have gone, and nothing there is
    its own any more. Errors are logged, not raised. *)

val watch_clients : (Ipaddr.V4.t VifMap.t -> unit Lwt.t) -> 'a Lwt.t
(** [watch_clients fn] calls [fn clients] with the list of backend clients in
    XenStore, and again each time XenStore updates. After an error, one of [fn]
    as well, it looks again after 1 s, 2 s and so on up to 30 s. *)

type network_config = {
  from_cmdline : bool;
      (* Specify if we have network configuration from command line or from qubesDB*)
  netvm_ip : Ipaddr.V4.t; (* The IP address of NetVM (our gateway) *)
  our_ip : Ipaddr.V4.t; (* The IP address of our interface to NetVM *)
  dns : Ipaddr.V4.t;
  dns2 : Ipaddr.V4.t;
}

val read_network_config : Qubes.DB.t -> network_config Lwt.t
(** [read_network_config db] fetches the configuration from QubesDB. If it isn't
    there yet, it waits until it is. *)

val db_root : Ipaddr.V4.t -> string
(** Returns the root path of the firewall rules in the QubesDB for a given IP
    address. *)

val read_rules :
  string Qubes.DB.KeyMap.t -> Ipaddr.V4.t -> Pf_qubes.Parse_qubes.rule list
(** [read_rules bindings ip] extracts firewall rule information for [ip] from
    [bindings]. If any rules fail to parse, it will return only one rule denying
    all traffic. *)

val print_network_config : network_config -> unit
val set_iptables_error : Qubes.DB.t -> string -> unit Lwt.t

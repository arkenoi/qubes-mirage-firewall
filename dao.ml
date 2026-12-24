(* Copyright (C) 2015, Thomas Leonard <thomas.leonard@unikernel.com>
   See the README file for details. *)

open Lwt.Infix
open Qubes

let src = Logs.Src.create "dao" ~doc:"QubesDB data access"

module Log = (val Logs.src_log src : Logs.LOG)

module ClientVif = struct
  type t = { domid : int; device_id : int }

  let pp f { domid; device_id } =
    Fmt.pf f "{domid=%d;device_id=%d}" domid device_id

  let compare = compare
end

module VifMap = struct
  include Map.Make (ClientVif)

  let rec of_list = function
    | [] -> empty
    | (k, v) :: rest -> add k v (of_list rest)

  let find key t = try Some (find key t) with Not_found -> None
end

(* Nothing is in a directory that is not there. The toolstack removes a client's
   while we look: it can be gone although the listing above it had it. *)
let directory ~handle dir =
  Lwt.catch
    (fun () ->
      Xen_os.Xs.directory handle dir >|= function
      | [ "" ] -> [] (* XenStore client bug *)
      | items -> items)
    (function Xs_protocol.Enoent _ -> Lwt.return [] | ex -> Lwt.fail ex)

let db_root client_ip = "/qubes-firewall/" ^ Ipaddr.V4.to_string client_ip

(* dom0 numbers the rules of a qube and leaves out what does not count here: a
   rule for an IPv6 address, one that has expired. So the numbers have gaps, and
   all that are there are read, in their order. What cannot be understood ends
   in deny-all. The same as Qubes' own agent does (qubesagent/firewall.py). *)
let read_rules rules client_ip =
  let root = db_root client_ip ^ "/" in
  let is_digit c = c >= '0' && c <= '9' in
  let parse number rule =
    let n = int_of_string number in
    Log.debug (fun f -> f "rule %d: %s" n rule);
    match Pf_qubes.Parse_qubes.parse_qubes ~number:n rule with
    | Error e ->
        Log.warn (fun f -> f "Error parsing rule %d: %s" n e);
        Error e
    | Ok { proto = Some `icmp; specialtarget = Some `dns; _ } ->
        (* dom0 lets it be written, nftables would refuse it *)
        Error (Fmt.str "rule %d: no DNS server is asked by ICMP" n)
    | Ok { dst = `hosts (Ipaddr.V6 _); _ } ->
        Error (Fmt.str "rule %d: an IPv6 address for a qube's IPv4 packets" n)
    | Ok rule ->
        Log.debug (fun f ->
            f "parsed rule: %a" Pf_qubes.Parse_qubes.pp_rule rule);
        Ok rule
  in
  let read key rule l =
    match l with
    | Error _ -> l
    | Ok _ when not (String.starts_with ~prefix:root key) -> l
    | Ok parsed -> (
        let n = String.length root in
        match String.sub key n (String.length key - n) with
        | "policy" -> l (* what no rule matches: dom0 knows no other than drop *)
        | number when String.length number = 4 && String.for_all is_digit number ->
            Result.map (fun rule -> rule :: parsed) (parse number rule)
        | other -> Error (Fmt.str "%S is not the number of a rule" other))
  in
  match Result.map List.rev (Qubes.DB.KeyMap.fold read rules (Ok [])) with
  | Ok l -> l
  | Error e ->
      Log.warn (fun f ->
          f "Defaulting to deny-all because of rule parse failure (%s)" e);
      [
        Pf_qubes.Parse_qubes.
          {
            action = Drop;
            proto = None;
            specialtarget = None;
            dst = `any;
            dstports = None;
            icmp_type = None;
            number = 0;
          };
      ]

let vifs client domid =
  let open Lwt.Syntax in
  match int_of_string_opt domid with
  | None ->
      Log.err (fun f -> f "Invalid domid %S" domid);
      Lwt.return []
  | Some domid ->
      let path = Fmt.str "backend/vif/%d" domid in
      let vifs_of_domain handle =
        let* devices = directory ~handle path in
        let ip_of_vif device_id =
          match int_of_string_opt device_id with
          | None ->
              Log.err (fun f ->
                  f "Invalid device ID %S for domid %d" device_id domid);
              Lwt.return_none
          | Some device_id -> (
              let vif = { ClientVif.domid; device_id } in
              let get_client_ip () =
                let* str =
                  Xen_os.Xs.read handle (Fmt.str "%s/%d/ip" path device_id)
                in
                let client_ip = List.hd (String.split_on_char ' ' str) in
                (* NOTE(dinosaure): it's safe to use [List.hd] here,
               [String.split_on_char] can not return an empty list. *)
                Lwt.return_some (vif, Ipaddr.V4.of_string_exn client_ip)
              in
              Lwt.catch get_client_ip @@ function
              | Xs_protocol.Enoent _ -> Lwt.return_none
              | Ipaddr.Parse_error (msg, client_ip) ->
                  Log.err (fun f ->
                      f "Error parsing IP address of %a from %s: %s"
                        ClientVif.pp vif client_ip msg);
                  Lwt.return_none
              | ex ->
                  (* not known to be gone: watch_clients changes nothing *)
                  Lwt.fail ex)
        in
        Lwt_list.filter_map_p ip_of_vif devices
      in
      Xen_os.Xs.immediate client vifs_of_domain

(* The backend's "type" for a vif. Logging only. An HVM's two vifs carry the same
   IP and differ only by domid, so a handover otherwise reads like a conflict.
   Reported verbatim: the GUEST's vif is the one marked vif_ioemu. *)
let vif_type { ClientVif.domid; device_id } =
  Xen_os.Xs.make () >>= fun xs ->
  Lwt.catch
    (fun () ->
      Xen_os.Xs.immediate xs (fun h ->
          Xen_os.Xs.read h (Fmt.str "backend/vif/%d/%d/type" domid device_id)))
    (fun _ -> Lwt.return "?")

(* Whether the toolstack is removing the vif. libxl sets the backend's online
   key to 0 before it asks the frontend to close, and nothing else writes it,
   so a guest that closes and reopens its device reads 1. A backend directory
   that is gone is a removal too. Any other error reads as not removing, which
   keeps the vif served. *)
let vif_detaching ({ ClientVif.domid; device_id } as vif) =
  Xen_os.Xs.make () >>= fun xs ->
  Lwt.catch
    (fun () ->
      Xen_os.Xs.immediate xs (fun h ->
          Xen_os.Xs.read h (Fmt.str "backend/vif/%d/%d/online" domid device_id))
      >|= fun online -> String.trim online = "0")
    (function
      | Xs_protocol.Enoent _ -> Lwt.return_true
      | ex ->
          Log.warn (fun f ->
              f "Cannot read the online key of %a: %s" ClientVif.pp vif
                (Printexc.to_string ex));
          Lwt.return_false)

(* Not the client's own keys: one that takes them away would end a pause that
   it has earned. *)
let wait_vif_removed { ClientVif.domid; device_id } =
  let online = Fmt.str "backend/vif/%d/%d/online" domid device_id in
  Lwt.catch
    (fun () ->
      Xen_os.Xs.make () >>= fun xs ->
      Xen_os.Xs.wait xs (fun h ->
          Lwt.catch
            (fun () ->
              Xen_os.Xs.read h online >|= fun online -> String.trim online = "0")
            (function
              | Xs_protocol.Enoent _ -> Lwt.return_true
              | ex -> Lwt.fail ex)
          >>= fun removed ->
          if removed then Lwt.return_unit else Lwt.fail Xs_protocol.Eagain))
    (function
      | Lwt.Canceled -> Lwt.fail Lwt.Canceled
      | _ -> fst (Lwt.task ()) (* xenstore does not say: that ends nothing *))

(* The driver domain's part of a removal, once the frontend has closed: the
   backend's state goes to Closed, then its directory goes. libxl waits for
   Closed, then up to 10 s for the directory to disappear, and fails the
   removal if the directory is already gone when it reads the state - so the
   directory stays a moment after Closed, as it does while xl devd runs the
   hotplug scripts for a Linux backend. Each step looks at the state and
   changes it in one transaction, so a directory removed meanwhile is not
   recreated, and one that the toolstack has made again since (it is at
   Initialising, which we never write, and online) is left to that vif. A step
   that xenstored refuses is tried again, a few times: a directory that stayed
   would make the toolstack's removal fail. *)
let finish_vif_removal ~gone { ClientVif.domid; device_id } =
  let path = Fmt.str "backend/vif/%d/%d" domid device_id in
  let step ~last =
    Xen_os.Xs.make () >>= fun xs ->
    Xen_os.Xs.transaction xs (fun h ->
        let read key = Xen_os.Xs.read h (path ^ "/" ^ key) in
        read "online" >>= fun online ->
        read "state" >>= fun state ->
        match Xen_os.Device_state.of_string state with
        | _ when gone () -> Lwt.return `Gone
        | Initialising when String.trim online <> "0" ->
            Lwt.return `Made_again
        | Closed when last -> Xen_os.Xs.rm h path >|= fun () -> `Gone
        | Closed -> Lwt.return `Closed
        | _ ->
            Xen_os.Xs.write h (path ^ "/state")
              Xen_os.Device_state.(to_string Closed)
            >|= fun () -> `Closed)
  in
  let rec go ~tries ~last =
    let next () = Mirage_sleep.ns (Duration.of_sec 1) in
    Lwt.catch
      (fun () -> step ~last)
      (function
        | Xs_protocol.Enoent _ -> Lwt.return `Gone (* by the toolstack *)
        | ex -> Lwt.return (`Refused ex))
    >>= function
    | `Gone -> Lwt.return_false
    | `Made_again -> Lwt.return_true
    | `Closed -> next () >>= fun () -> go ~tries ~last:true
    | `Refused ex ->
        Log.warn (fun f ->
            f "Cannot remove %s: %s%s" path (Printexc.to_string ex)
              (if tries > 1 then "; trying again" else ""));
        if tries > 1 then next () >>= fun () -> go ~tries:(tries - 1) ~last
        else Lwt.return_false
  in
  go ~tries:5 ~last:false

let watch_clients fn =
  let backend_vifs = "backend/vif" in
  let pause = ref 1 in
  let look xs ~watched handle =
    directory ~handle backend_vifs >>= fun items ->
    Lwt_list.map_p (vifs xs) items >>= fun items ->
    fn (List.concat items |> VifMap.of_list) >>= fun () ->
    (* The first look asks for the watch, which can still be refused; the
       second one follows at once. *)
    if !watched then pause := 1;
    watched := true;
    (* Wait for further updates *)
    Lwt.fail Xs_protocol.Eagain
  in
  let rec watch () =
    Log.info (fun f -> f "Watching %s" backend_vifs);
    Lwt.catch
      (fun () ->
        Xen_os.Xs.make () >>= fun xs ->
        Xen_os.Xs.wait xs (look xs ~watched:(ref false)))
      (function
        | Lwt.Canceled -> Lwt.fail Lwt.Canceled
        | ex ->
            (* The clients stay as they are meanwhile. The next change may be
               hours away, and one that we have missed is not told again. *)
            let wait = !pause in
            pause := min 30 (2 * wait);
            Log.err (fun f ->
                f "Cannot tell which clients there are: %s; looking again in %d s"
                  (Printexc.to_string ex) wait);
            Mirage_sleep.ns (Duration.of_sec wait) >>= watch)
  in
  watch ()

type network_config = {
  from_cmdline : bool;
      (* Specify if we have network configuration from command line or from qubesDB*)
  netvm_ip : Ipaddr.V4.t; (* The IP address of NetVM (our gateway) *)
  our_ip : Ipaddr.V4.t; (* The IP address of our interface to NetVM *)
  dns : Ipaddr.V4.t;
  dns2 : Ipaddr.V4.t;
}

exception Missing_key of string

let try_read_network_config db =
  let get name =
    match DB.KeyMap.find_opt name db with
    | None -> raise (Missing_key name)
    | Some value -> Ipaddr.V4.of_string_exn value
  in
  let our_ip = get "/qubes-ip" in
  (* - IP address for this VM (only when VM has netvm set) *)
  let netvm_ip = get "/qubes-gateway" in
  (* - default gateway IP (only when VM has netvm set); VM should add host route to this address directly via eth0 (or whatever default interface name is) *)
  let dns = get "/qubes-primary-dns" in
  let dns2 = get "/qubes-secondary-dns" in
  { from_cmdline = false; netvm_ip; our_ip; dns; dns2 }

let read_network_config qubesDB =
  let rec aux bindings =
    try Lwt.return (try_read_network_config bindings)
    with Missing_key key ->
      Log.warn (fun f ->
          f "QubesDB key %S not (yet) present; waiting for QubesDB to change..."
            key);
      DB.after qubesDB bindings >>= aux
  in
  aux (DB.bindings qubesDB)

let print_network_config config =
  Log.info (fun f ->
      f
        "@[<v2>Current network configuration (QubesDB or command line):@,\
         NetVM IP on uplink network: %a@,\
         Our IP on client networks:  %a@,\
         DNS primary resolver:       %a@,\
         DNS secondary resolver:     %a@]"
        Ipaddr.V4.pp config.netvm_ip Ipaddr.V4.pp config.our_ip Ipaddr.V4.pp
        config.dns Ipaddr.V4.pp config.dns2)

let set_iptables_error db = Qubes.DB.write db "/qubes-iptables-error"

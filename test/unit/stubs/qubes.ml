(* The parts of mirage-qubes the firewall's packet path touches. QubesDB is
   empty, and changes only when a test sets it. *)
module DB = struct
  module KeyMap = Map.Make (String)
  type t = unit
  let current = ref KeyMap.empty
  let changed : unit Lwt_condition.t = Lwt_condition.create ()
  let set keys = current := KeyMap.of_seq (List.to_seq keys); Lwt_condition.broadcast changed ()
  let rec after () seen =
    if KeyMap.equal String.equal seen !current then Lwt.bind (Lwt_condition.wait changed) (fun () -> after () seen)
    else Lwt.return !current
  let got_new_commit () _ _ = fst (Lwt.wait ())
end

module Misc = struct
  let check_memory ?fraction:_ () = `Ok
end

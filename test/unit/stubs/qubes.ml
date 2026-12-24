(* The parts of mirage-qubes the firewall's packet path touches. QubesDB
   never changes in the tests. *)
module DB = struct
  module KeyMap = Map.Make (String)
  type t = unit
  let bindings () = KeyMap.empty
  let after () _ = fst (Lwt.wait ())
  let got_new_commit () _ _ = fst (Lwt.wait ())
  let write () _ _ = Lwt.return_unit
end

module Misc = struct
  let check_memory ?fraction:_ () = `Ok
end

--  Copyright 2026 Ryan
--  SPDX-License-Identifier: Apache-2.0

package body Sigma_Verdict.Group_Keys with SPARK_Mode is

   function To_Key (S : String) return Key_Result is
      R : Key_Result;
   begin
      if S'Length > Max_Key_Length then
         return R;
      end if;
      R.Ok := True;
      R.Value.Length := S'Length;
      for I in 1 .. S'Length loop
         pragma Loop_Invariant (R.Value.Length = S'Length);
         R.Value.Data (I) := S (S'First + (I - 1));
      end loop;
      return R;
   end To_Key;

   function Same (A, B : Key_Text) return Boolean is
   begin
      if A.Length /= B.Length then
         return False;
      end if;
      for I in 1 .. A.Length loop
         if A.Data (I) /= B.Data (I) then
            return False;
         end if;
      end loop;
      return True;
   end Same;

   procedure Clear (T : in out Table) is
   begin
      T.Count := 0;
   end Clear;

   function Find (T : Table; Key : Key_Text) return Natural is
   begin
      for I in 1 .. T.Count loop
         pragma Loop_Invariant (T.Count <= Max_Groups);
         if T.Used (I) and then Same (T.Keys (I), Key) then
            return I;
         end if;
      end loop;
      return 0;
   end Find;

   procedure Find_Or_Create
     (T : in out Table; Key : Key_Text; Slot : out Natural; Ok : out Boolean)
   is
      Found : Natural;
   begin
      Found := Find (T, Key);
      if Found > 0 then
         Slot := Found;
         Ok := True;
         return;
      end if;
      if T.Count = Max_Groups then
         Slot := 0;
         Ok := False;
         return;
      end if;
      T.Count := T.Count + 1;
      T.Keys (T.Count) := Key;
      T.Used (T.Count) := True;
      Slot := T.Count;
      Ok := True;
   end Find_Or_Create;

end Sigma_Verdict.Group_Keys;

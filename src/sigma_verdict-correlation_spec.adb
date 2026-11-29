--  Copyright 2026 Ryan
--  SPDX-License-Identifier: Apache-2.0

package body Sigma_Verdict.Correlation_Spec with SPARK_Mode is

   function To_Text (S : String) return Text_Result is
      R : Text_Result;
   begin
      if S'Length > Max_Text then
         return R;
      end if;
      R.Ok := True;
      R.Value.Length := S'Length;
      for I in 1 .. S'Length loop
         pragma Loop_Invariant (R.Value.Length = S'Length);
         R.Value.Data (I) := S (S'First + (I - 1));
      end loop;
      return R;
   end To_Text;

   function Same (A, B : Text) return Boolean is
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

   function Resolve
     (S : Spec; Count : Catalog_Count; Cat : Catalog) return Resolution
   is
      Result : Resolution;
      Found  : Natural;
   begin
      for R in 1 .. S.Rule_Count loop
         pragma Loop_Invariant (Result.Ok or else Result.Missing in 1 .. R);
         Found := 0;
         for C in 1 .. Count loop
            pragma Loop_Invariant (Found = 0 or else Found in 1 .. C);
            if Same (S.Rules (R), Cat (C)) then
               Found := C;
               exit;
            end if;
         end loop;
         if Found = 0 then
            Result.Ok := False;
            Result.Missing := R;
            return Result;
         end if;
         Result.Refs (R) := Found;
      end loop;
      return Result;
   end Resolve;

   function Field_For
     (S : Spec; Group : Text; Rule_Index : Positive) return Text
   is
   begin
      for A in 1 .. S.Aliases_Count loop
         if Same (S.Aliases (A).Name, Group) then
            if Rule_Index <= S.Rule_Count
              and then S.Aliases (A).Has (Rule_Index)
            then
               return S.Aliases (A).Fields (Rule_Index);
            end if;
            return Group;
         end if;
      end loop;
      return Group;
   end Field_For;

   function Has_Field (S : Spec; Field : Text) return Boolean is
   begin
      for I in 1 .. S.Field_Count loop
         if Same (S.Fields (I), Field) then
            return True;
         end if;
      end loop;
      return False;
   end Has_Field;

end Sigma_Verdict.Correlation_Spec;

--  Copyright 2026 Ryan
--  SPDX-License-Identifier: Apache-2.0

package body Sigma_Verdict.Value_Window with SPARK_Mode is

   function To_Value (S : String) return Value_Result is
      R : Value_Result;
   begin
      if S'Length > Max_Value_Length then
         return R;
      end if;
      R.Ok := True;
      R.Value.Length := S'Length;
      for I in 1 .. S'Length loop
         pragma Loop_Invariant (R.Value.Length = S'Length);
         R.Value.Data (I) := S (S'First + (I - 1));
      end loop;
      return R;
   end To_Value;

   function Same (A, B : Value_Text) return Boolean is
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

   procedure Clear (W : in out Window) is
   begin
      W.Count := 0;
      W.Next := 1;
      W.Last := 0;
   end Clear;

   procedure Observe (W : in out Window; Stamp : Tick; Value : Value_Text) is
   begin
      if W.Count < Max_Events then
         W.Count := W.Count + 1;
         W.Events (W.Count) := (Time => Stamp, Value => Value);
      else
         W.Events (W.Next) := (Time => Stamp, Value => Value);
         if W.Next = Max_Events then
            W.Next := 1;
         else
            W.Next := W.Next + 1;
         end if;
      end if;
      W.Last := Stamp;
   end Observe;

   function Distinct_In_Window
     (W : Window; Now : Tick; Length : Span) return Event_Count
   is
      Result : Event_Count := 0;
   begin
      for I in 1 .. W.Count loop
         pragma Loop_Invariant (Result <= I - 1);
         pragma Loop_Invariant (Result <= Max_Events);
         if In_Window (W.Events (I).Time, Now, Length) then
            declare
               Duplicate : Boolean := False;
            begin
               for J in 1 .. I - 1 loop
                  if In_Window (W.Events (J).Time, Now, Length)
                    and then Same (W.Events (J).Value, W.Events (I).Value)
                  then
                     Duplicate := True;
                     exit;
                  end if;
               end loop;
               if not Duplicate then
                  Result := Result + 1;
               end if;
            end;
         end if;
      end loop;
      return Result;
   end Distinct_In_Window;

end Sigma_Verdict.Value_Window;

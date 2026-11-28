--  Copyright 2026 Ryan
--  SPDX-License-Identifier: Apache-2.0

package body Sigma_Verdict.Correlation with SPARK_Mode is

   procedure Clear (W : in out Window) is
   begin
      W.Count := 0;
      W.Next := 1;
      W.Last := 0;
   end Clear;

   procedure Observe (W : in out Window; Time : Tick) is
   begin
      if W.Count < Max_Events then
         W.Count := W.Count + 1;
         W.Events (W.Count) := (Time => Time);
      else
         W.Events (W.Next) := (Time => Time);
         if W.Next = Max_Events then
            W.Next := 1;
         else
            W.Next := W.Next + 1;
         end if;
      end if;
      W.Last := Time;
   end Observe;

   function Count_In_Window
     (W : Window; Now : Tick; Length : Span) return Event_Count
   is
      Result : Event_Count := 0;
   begin
      for I in 1 .. W.Count loop
         pragma Loop_Invariant (Result <= I - 1);
         pragma Loop_Invariant (Result <= Max_Events);
         if In_Window (W.Events (I).Time, Now, Length) then
            Result := Result + 1;
         end if;
      end loop;
      return Result;
   end Count_In_Window;

   function Holds
     (C : Compare_Kind; Value : Event_Count; Threshold : Natural)
      return Boolean
   is
   begin
      case C is
         when Cmp_GT =>
            return Value > Threshold;
         when Cmp_GTE =>
            return Value >= Threshold;
         when Cmp_LT =>
            return Value < Threshold;
         when Cmp_LTE =>
            return Value <= Threshold;
         when Cmp_EQ =>
            return Value = Threshold;
      end case;
   end Holds;

end Sigma_Verdict.Correlation;

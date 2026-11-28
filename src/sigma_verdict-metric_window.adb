--  Copyright 2026 Ryan
--  SPDX-License-Identifier: Apache-2.0

package body Sigma_Verdict.Metric_Window with SPARK_Mode is

   procedure Clear (W : in out Window) is
   begin
      W.Count := 0;
      W.Next := 1;
      W.Last := 0;
   end Clear;

   procedure Observe (W : in out Window; Stamp : Tick; Value : Number) is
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

   function Sum_In_Window
     (W : Window; Now : Tick; Length : Span) return Number_Result
   is
      Result : Number_Result := (Ok => True, Value => 0);
   begin
      for I in 1 .. W.Count loop
         pragma Loop_Invariant (W.Count <= Max_Events);
         if In_Window (W.Events (I).Time, Now, Length) then
            declare
               V : constant Number := W.Events (I).Value;
            begin
               if V > 0 and then Result.Value > Number'Last - V then
                  return (Ok => False, Value => 0);
               elsif V < 0 and then Result.Value < Number'First - V then
                  return (Ok => False, Value => 0);
               end if;
               Result.Value := Result.Value + V;
            end;
         end if;
      end loop;
      return Result;
   end Sum_In_Window;

   function Count_In_Window
     (W : Window; Now : Tick; Length : Span) return Event_Count
   is
      Result : Event_Count := 0;
   begin
      for I in 1 .. W.Count loop
         pragma Loop_Invariant (W.Count <= Max_Events);
         pragma Loop_Invariant (Result <= I - 1);
         if In_Window (W.Events (I).Time, Now, Length) then
            Result := Result + 1;
         end if;
      end loop;
      return Result;
   end Count_In_Window;

   function Average_In_Window
     (W : Window; Now : Tick; Length : Span) return Float_Result
   is
      Sum   : Long_Float := 0.0;
      Count : Natural := 0;
   begin
      for I in 1 .. W.Count loop
         pragma Loop_Invariant (W.Count <= Max_Events);
         pragma Loop_Invariant (Count <= I - 1);
         if In_Window (W.Events (I).Time, Now, Length) then
            Sum := Sum + Long_Float (W.Events (I).Value);
            Count := Count + 1;
         end if;
      end loop;
      if Count = 0 then
         return (Ok => False, Value => 0.0);
      end if;
      return (Ok => True, Value => Sum / Long_Float (Count));
   end Average_In_Window;

   function Percentile_In_Window
     (W : Window; Now : Tick; Length : Span;
      P : Percentile_Range := Default_Percentile) return Number_Result
   is
      Count : constant Event_Count := Count_In_Window (W, Now, Length);
      Rank  : constant Long_Long_Integer :=
        (Long_Long_Integer (P) * Long_Long_Integer (Count) + 99) / 100;
      Best  : Number := 0;
      Found : Boolean := False;
   begin
      if Count = 0 then
         return (Ok => False, Value => 0);
      end if;
      for I in 1 .. W.Count loop
         pragma Loop_Invariant (W.Count <= Max_Events);
         if In_Window (W.Events (I).Time, Now, Length) then
            declare
               Candidate : constant Number := W.Events (I).Value;
               At_Or_Below : Natural := 0;
            begin
               for J in 1 .. W.Count loop
                  pragma Loop_Invariant (W.Count <= Max_Events);
                  pragma Loop_Invariant (At_Or_Below <= J - 1);
                  if In_Window (W.Events (J).Time, Now, Length)
                    and then W.Events (J).Value <= Candidate
                  then
                     At_Or_Below := At_Or_Below + 1;
                  end if;
               end loop;
               if Long_Long_Integer (At_Or_Below) >= Rank
                 and then (not Found or else Candidate < Best)
               then
                  Best := Candidate;
                  Found := True;
               end if;
            end;
         end if;
      end loop;
      return (Ok => Found, Value => Best);
   end Percentile_In_Window;

   function Holds
     (C : Compare_Kind; Value : Number; Limit : Number) return Boolean
   is
   begin
      case C is
         when Threshold.Cmp_GT  => return Value > Limit;
         when Threshold.Cmp_GTE => return Value >= Limit;
         when Threshold.Cmp_LT  => return Value < Limit;
         when Threshold.Cmp_LTE => return Value <= Limit;
         when Threshold.Cmp_EQ  => return Value = Limit;
         when Threshold.Cmp_NEQ => return Value /= Limit;
      end case;
   end Holds;

   function Holds
     (C : Compare_Kind; Value : Long_Float; Limit : Long_Float)
      return Boolean
   is
   begin
      case C is
         when Threshold.Cmp_GT  => return Value > Limit;
         when Threshold.Cmp_GTE => return Value >= Limit;
         when Threshold.Cmp_LT  => return Value < Limit;
         when Threshold.Cmp_LTE => return Value <= Limit;
         when Threshold.Cmp_EQ  => return Value = Limit;
         when Threshold.Cmp_NEQ => return Value /= Limit;
      end case;
   end Holds;

end Sigma_Verdict.Metric_Window;

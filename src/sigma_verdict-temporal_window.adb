--  Copyright 2026 Ryan
--  SPDX-License-Identifier: Apache-2.0

package body Sigma_Verdict.Temporal_Window with SPARK_Mode is

   procedure Clear (W : in out Window) is
   begin
      W.Count := 0;
      W.Next := 1;
      W.Last := 0;
   end Clear;

   procedure Observe (W : in out Window; Stamp : Tick; Rule : Rule_Index) is
   begin
      if W.Count < Max_Events then
         W.Count := W.Count + 1;
         W.Events (W.Count) := (Time => Stamp, Rule => Rule);
      else
         W.Events (W.Next) := (Time => Stamp, Rule => Rule);
         if W.Next = Max_Events then
            W.Next := 1;
         else
            W.Next := W.Next + 1;
         end if;
      end if;
      W.Last := Stamp;
   end Observe;

   function Physical (W : Window; N : Positive) return Positive is
      Offset : Natural;
   begin
      if W.Count < Max_Events then
         return N;
      end if;
      Offset := (W.Next - 1) + (N - 1);
      if Offset < Max_Events then
         return Offset + 1;
      else
         return Offset + 1 - Max_Events;
      end if;
   end Physical;

   function Observation_At (W : Window; N : Positive) return Observation is
     (W.Events (Physical (W, N)));

   function Seen_Set
     (W : Window; Now : Tick; Length : Span) return Rule_Set
   is
      Seen : Rule_Set := [others => False];
   begin
      for I in 1 .. W.Count loop
         pragma Loop_Invariant (W.Count <= Max_Events);
         if In_Window (W.Events (I).Time, Now, Length) then
            Seen (W.Events (I).Rule) := True;
         end if;
      end loop;
      return Seen;
   end Seen_Set;

   function All_Seen
     (W : Window; Now : Tick; Length : Span;
      Required : Rule_Set) return Boolean
   is
      Seen : constant Rule_Set := Seen_Set (W, Now, Length);
   begin
      for R in Rule_Index loop
         if Required (R) and then not Seen (R) then
            return False;
         end if;
      end loop;
      return True;
   end All_Seen;

   function Ordered
     (W : Window; Now : Tick; Length : Span;
      Req_Count : Rule_Count; Req : Rule_Array) return Boolean
   is
      Pos : Natural := 1;
   begin
      if Req_Count = 0 then
         return True;
      end if;
      for N in 1 .. W.Count loop
         pragma Loop_Invariant
           (Pos >= 1 and then Pos <= Req_Count + 1);
         declare
            O : constant Observation := Observation_At (W, N);
         begin
            if In_Window (O.Time, Now, Length)
              and then Pos <= Req_Count
              and then O.Rule = Req (Pos)
            then
               Pos := Pos + 1;
            end if;
         end;
      end loop;
      return Pos > Req_Count;
   end Ordered;

end Sigma_Verdict.Temporal_Window;

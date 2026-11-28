with Ada.Text_IO;
with Sigma_Verdict.Boundary;
with Sigma_Verdict.Correlation;
with Sigma_Verdict.Threshold;
with Sigma_Verdict.Time;
with Sigma_Verdict.Value_Window;

--  P5 state-model smoke: timeframe parsing + bounded window counting.
procedure Correlation_Smoke is

   package Corr is new Sigma_Verdict.Correlation (Max_Events => 4);
   package Values is new Sigma_Verdict.Value_Window
     (Max_Events => 4, Max_Value_Length => 8);
   use Corr;
   use Sigma_Verdict.Threshold;
   use type Sigma_Verdict.Time.Tick;

   W : Window;

   procedure Check (Cond : Boolean; Name : String) is
   begin
      if not Cond then
         raise Program_Error with "FAILED: " & Name;
      end if;
   end Check;

   procedure Expect_Time (Text : String; Want : Natural) is
      T  : Natural;
      Ok : Boolean;
   begin
      Sigma_Verdict.Boundary.Parse_Timeframe (Text, T, Ok);
      Check (Ok and then T = Want, "timeframe " & Text);
   end Expect_Time;

   procedure Expect_Bad_Time (Text : String) is
      T  : Natural;
      Ok : Boolean;
   begin
      Sigma_Verdict.Boundary.Parse_Timeframe (Text, T, Ok);
      Check (not Ok and then T = 0, "bad timeframe " & Text);
   end Expect_Bad_Time;

begin
   Expect_Time ("30s", 30);
   Expect_Time ("5m", 300);
   Expect_Time ("1h", 3_600);
   Expect_Time ("1d", 86_400);
   Expect_Time ("2w", 1_209_600);
   Expect_Bad_Time ("");
   Expect_Bad_Time ("5");
   Expect_Bad_Time ("5x");
   Expect_Bad_Time ("0s");
   Expect_Bad_Time ("+5m");
   Expect_Bad_Time ("999999999999999999999h");
   Ada.Text_IO.Put_Line ("timeframe: parse checks passed");

   W := Empty_Window;
   Check (Count_In_Window (W, 100, 10) = 0, "empty window");
   Check (not Matches (W, 100, 10, Cmp_GT, 0), "empty no match");

   Observe (W, 10);
   Observe (W, 20);
   Observe (W, 30);
   Observe (W, 40);
   Check (W.Count = 4 and then W.Last = 40, "window full");
   Check (Count_In_Window (W, 40, 100) = 4, "window all retained");
   Check (Count_In_Window (W, 40, 25) = 3, "window span 25");

   --  Capacity 4: 50 overwrites the oldest (10), then 60 overwrites 20.
   Observe (W, 50);
   Check (W.Count = 4 and then W.Last = 50, "wrapped count");
   Check (Count_In_Window (W, 50, 100) = 4, "wrapped retained");
   Check (Count_In_Window (W, 50, 25) = 3, "wrapped span 25");

   Observe (W, 60);
   Check (Count_In_Window (W, 60, 20) = 2, "wrapped span 20");
   Check (Matches (W, 60, 20, Cmp_GT, 2) = False, "gt threshold");
   Check (Matches (W, 60, 20, Cmp_GTE, 2), "gte threshold");
   Check (Matches (W, 60, 20, Cmp_EQ, 2), "eq threshold");
   Check (Matches (W, 60, 20, Cmp_LT, 2) = False, "lt threshold");
   Check (Matches (W, 60, 20, Cmp_LTE, 2), "lte threshold");

   --  Saturating low edge: Now < span means every retained tick is in.
   Check (Count_In_Window (W, 5, 100) = 0, "future ticks excluded");
   Check (Count_In_Window (W, 60, 100) = 4, "all retained");

   Clear (W);
   Check (W.Count = 0 and then W.Last = 0, "clear");
   Check (Count_In_Window (W, 100, 10) = 0, "clear count");

   Ada.Text_IO.Put_Line ("window: count/match checks passed");

   declare
      VW : Values.Window;
      VA : constant Values.Value_Text := Values.To_Value ("alice").Value;
      VB : constant Values.Value_Text := Values.To_Value ("bob").Value;
      VC : constant Values.Value_Text := Values.To_Value ("carol").Value;
   begin
      Check (Values.To_Value ("toolongvalue").Ok = False,
             "value over capacity");
      Check (Values.Same (VA, VA), "value same");
      Check (not Values.Same (VA, VB), "value different");

      VW := Values.Empty_Window;
      Values.Observe (VW, 10, VA);
      Values.Observe (VW, 20, VB);
      Values.Observe (VW, 30, VA);
      Values.Observe (VW, 40, VC);
      Check (Values.Distinct_In_Window (VW, 40, 100) = 3,
             "distinct all");
      Check (Values.Distinct_In_Window (VW, 40, 25) = 3,
             "distinct span 25");
      Check (Values.Distinct_In_Window (VW, 40, 15) = 2,
             "distinct span 15");

      Values.Observe (VW, 50, VB);
      Check (Values.Distinct_In_Window (VW, 50, 100) = 3,
             "distinct wrapped");
      Check (Values.Distinct_In_Window (VW, 50, 20) = 2,
             "distinct wrapped span 20");
      Check (not Values.Matches (VW, 50, 20, Cmp_GT, 2),
             "value gt threshold");
      Check (Values.Matches (VW, 50, 20, Cmp_GTE, 2),
             "value gte threshold");

      Values.Clear (VW);
      Check (Values.Distinct_In_Window (VW, 50, 20) = 0,
             "value clear");
   end;
   Ada.Text_IO.Put_Line ("value window: distinct/match checks passed");
end Correlation_Smoke;

--  Copyright 2026 Ryan
--  SPDX-License-Identifier: Apache-2.0
--
--  P5 group-key table: caller-owned mapping from a bounded key to a
--  slot index. The caller keeps one correlation window per slot; the
--  core never allocates or owns the windows.
--
--  Keys are append-only until Clear. A deployment that needs eviction
--  can Clear the table and its parallel windows together; eviction
--  policy belongs to the caller (D1).

with Sigma_Verdict.Limits;

generic
   Max_Groups     : Positive := Limits.Default_Correlation_Groups;
   Max_Key_Length : Positive := Limits.Default_Correlation_Value_Length;
package Sigma_Verdict.Group_Keys with SPARK_Mode is

   type Key_Text is record
      Length : Natural := 0;
      Data   : String (1 .. Max_Key_Length) := [others => ' '];
   end record
     with Dynamic_Predicate => Key_Text.Length <= Max_Key_Length;

   type Key_Result is record
      Ok    : Boolean := False;
      Value : Key_Text;
   end record;

   function To_Key (S : String) return Key_Result
     with Post => (if To_Key'Result.Ok
                   then To_Key'Result.Value.Length = S'Length
                   else True);
   --  Bounded copy; Ok = False when S exceeds Max_Key_Length.

   function Same (A, B : Key_Text) return Boolean;
   --  Exact byte equality of the significant slices.

   subtype Group_Index is Positive range 1 .. Max_Groups;
   subtype Group_Count is Natural range 0 .. Max_Groups;

   type Key_Array is array (Group_Index) of Key_Text;
   type Used_Array is array (Group_Index) of Boolean;

   type Table is record
      Keys  : Key_Array := [others => <>];
      Used  : Used_Array := [others => False];
      Count : Group_Count := 0;
   end record;

   function Empty_Table return Table is
     ((Keys => [others => <>], Used => [others => False], Count => 0));

   procedure Clear (T : in out Table)
     with Post => T.Count = 0;

   function Find (T : Table; Key : Key_Text) return Natural
     with Post => Find'Result <= T.Count;
   --  1-based slot of Key, or 0 when absent.

   procedure Find_Or_Create
     (T : in out Table; Key : Key_Text; Slot : out Natural; Ok : out Boolean)
     with Post =>
       (if Ok
        then Slot in 1 .. T.Count and then T.Count >= T.Count'Old
        else Slot = 0 and then T.Count = T.Count'Old);
   --  Returns the existing slot or appends Key. Ok = False when the
   --  table is full; Slot is then 0 and the table is unchanged.

end Sigma_Verdict.Group_Keys;

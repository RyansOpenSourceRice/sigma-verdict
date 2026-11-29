--  Copyright 2026 Ryan
--  SPDX-License-Identifier: Apache-2.0

with Sigma_Verdict.IP;
with Sigma_Verdict.Limits;
with Sigma_Verdict.Threshold;
with Yaml;
with Yaml.Parser;

use Yaml;
use Yaml.Parser;

package body Sigma_Verdict.Boundary with SPARK_Mode => Off is

   use E;
   use type Correlation_Spec.Kind;

package IP renames Sigma_Verdict.IP;

   Max_Key_Length      : constant := 256;
   Max_Metadata_Length : constant := 1024;
   Max_Stack_Depth     : constant := 16;
   Max_Cond_Length  : constant := 1024;
   Max_Cond_Tokens  : constant := 64;
   Max_Token_Length : constant := 128;

   subtype Key_Buffer is String (1 .. Max_Key_Length);
   subtype Cond_Buffer is String (1 .. Max_Cond_Length);
   subtype Token_Buffer is String (1 .. Max_Token_Length);

   type Frame_Kind is
     (F_Root, F_Skip, F_Detection, F_Selection, F_Logsource);

   type Frame is record
      Kind         : Frame_Kind := F_Root;
      Expects_Key  : Boolean := True;
      Ignored      : Boolean := False;
      Key_Len      : Natural := 0;
      Key          : Key_Buffer := [others => ' '];
      Sel_Index    : Natural := 0;
      --  List accumulation for `Field: [a, b]` values.
      In_List      : Boolean := False;
      List_Is_Int  : Boolean := True;
      List_Has_Int : Boolean := False;
      List_Has_Txt : Boolean := False;
      List_Count   : Natural := 0;
      List_Ints    : E.Int_Array := [others => 0];
      List_Items   : E.Value_Text_Array :=
        [others => (Length => 0,
                    Data   => [others => ' '])];
   end record;

   type Frame_Stack is array (1 .. Max_Stack_Depth) of Frame;

   type Loader is record
      Rule       : E.Compiled_Rule;
      Frames     : Frame_Stack;
      Depth      : Natural := 0;
      In_Detect  : Boolean := False;
      Error      : Load_Error := Load_Ok;
      Detail     : Natural := 0;
      Cond_Len   : Natural := 0;
      Cond       : Cond_Buffer := [others => ' '];
      Cond_Loc   : Natural := 0;
      Have_Cond  : Boolean := False;
      Seen_Title     : Boolean := False;
      Seen_Id        : Boolean := False;
      Seen_Status    : Boolean := False;
      Seen_License   : Boolean := False;
      Seen_Logsource : Boolean := False;
      Seen_Detection : Boolean := False;
      Seen_Condition : Boolean := False;
      Log_Entries    : Natural := 0;
      Log_Classifier : Boolean := False;
   end record;

   procedure Fail (L : in out Loader; E : Load_Error; Loc : Natural := 0) is
   begin
      if L.Error = Load_Ok then
         L.Error := E;
         L.Detail := Loc;
      end if;
   end Fail;

    --  Reset an out rule without routing a whole Compiled_Rule through
    --  an aggregate: a whole-rule transient would be ~Rule'Size on the
    --  primary stack (3.6 MB with P3a programs; found by -fstack-usage
    --  when yaml_smoke overflowed 8 MB). Counts only: every reader
    --  gates on Sel_Count/Node_Count/Field_Count, and every append
    --  fully initializes its slot (Open_Selection, Add_Node), so
    --  stale array data is unreachable. Equivalent to Empty_Rule.
    procedure Clear_Rule (R : out E.Compiled_Rule) is
    begin
       R.Sel_Count := 0;
       R.Node_Count := 0;
       R.Root := 0;
    end Clear_Rule;

   procedure Copy_Key
     (L : in out Loader; Text : String; Loc : Natural)
   is
      F : Frame renames L.Frames (L.Depth);
   begin
      if Text'Length > Max_Key_Length then
         Fail (L, Load_Too_Long, Loc);
         return;
      end if;
      F.Key_Len := Text'Length;
      F.Key (1 .. Text'Length) := Text;
      F.Expects_Key := False;
   end Copy_Key;

   function Pending_Key (L : Loader) return String is
      F : Frame renames L.Frames (L.Depth);
   begin
      return F.Key (1 .. F.Key_Len);
   end Pending_Key;

   procedure Push (L : in out Loader; Kind : Frame_Kind; Loc : Natural) is
   begin
      if L.Depth >= Max_Stack_Depth then
         Fail (L, Load_Internal, Loc);
         return;
      end if;
      L.Depth := L.Depth + 1;
      L.Frames (L.Depth) :=
        (Kind => Kind, Expects_Key => True, Ignored => False,
         Key_Len => 0, Key => [others => ' '], Sel_Index => 0,
         In_List => False, List_Is_Int => True,
         List_Has_Int => False, List_Has_Txt => False,
         List_Count => 0, List_Ints => [others => 0],
         List_Items =>
           [others => (Length => 0, Data => [others => ' '])]);
   end Push;

   procedure Pop (L : in out Loader) is
   begin
      if L.Depth >= 1 then
         if L.Frames (L.Depth).Kind = F_Detection then
            L.In_Detect := False;
         end if;
         L.Depth := L.Depth - 1;
      end if;
   end Pop;

   function Fold_Char (C : Character) return Character is
     (if C in 'A' .. 'Z'
      then Character'Val (Character'Pos (C) + 32)
      else C);

   function Same_Folded (A, B : String) return Boolean is
     (A'Length = B'Length
      and then (for all I in 0 .. A'Length - 1 =>
                  Fold_Char (A (A'First + I)) =
                    Fold_Char (B (B'First + I))));

   --------------------------------
   --  Metadata validation (P6) --
   --------------------------------

   function Is_Metadata_Text (S : String) return Boolean is
      Has_Non_Space : Boolean := False;
   begin
      if S'Length = 0 or else S'Length > Max_Metadata_Length then
         return False;
      end if;
      if S (S'First) = ' ' or else S (S'Last) = ' ' then
         return False;
      end if;
      for I in S'Range loop
         if S (I) < ' ' or else S (I) = ASCII.DEL then
            return False;
         end if;
         if S (I) /= ' ' then
            Has_Non_Space := True;
         end if;
      end loop;
      return Has_Non_Space;
   end Is_Metadata_Text;

   function Is_Hex_Digit (C : Character) return Boolean is
     (C in '0' .. '9' or else C in 'a' .. 'f' or else C in 'A' .. 'F');

   function Is_UUID (S : String) return Boolean is
      Base : constant Integer := S'First - 1;
   begin
      if S'Length /= 36 then
         return False;
      end if;
      for I in S'Range loop
         declare
            Pos : constant Integer := I - Base;
         begin
            if Pos in 9 | 14 | 19 | 24 then
               if S (I) /= '-' then
                  return False;
               end if;
            elsif not Is_Hex_Digit (S (I)) then
               return False;
            end if;
         end;
      end loop;
      return True;
   end Is_UUID;

   function Is_Status_Value (S : String) return Boolean is
     (Same_Folded (S, "stable")
      or else Same_Folded (S, "test")
      or else Same_Folded (S, "experimental")
      or else Same_Folded (S, "deprecated")
      or else Same_Folded (S, "unsupported"));

   function Is_Logsource_Key (S : String) return Boolean is
     (S = "category" or else S = "product"
      or else S = "service" or else S = "definition");

   function Is_Logsource_Classifier (S : String) return Boolean is
     (S = "category" or else S = "product" or else S = "service");

   --------------------------------
   --  View derivation (P1b) --
   --------------------------------
   --  The core matches over bytes; every byte transform lives here
   --  (auditable, SPARK off). Illegal view input is Load_Bad_Value,
   --  over-capacity derivations are Load_Too_Long, never silent loss.
   --  Semantics mirror pySigma 2.1.0 exactly (local reference clone).

   B64_Alphabet : constant String :=
     "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

   function Is_Word_Char (C : Character) return Boolean is
     (C in 'A' .. 'Z' or else C in 'a' .. 'z' or else C in '0' .. '9'
      or else C = '_');
   --  ASCII approximation of the Python \w class in the pySigma
   --  windash rule (documented divergence for non-ASCII, see DESIGN).

   --  Standard base64 over raw bytes. Out_Text must hold at least
   --  4 * ((Data'Length + 2) / 3) characters.
   procedure B64_Encode
     (Data : String; Out_Text : out String; Out_Len : out Natural)
   is
      O           : Natural := 0;
      I           : Natural := Data'First;
      B0, B1, B2  : Natural;
      Have1, Have2 : Boolean;
   begin
      Out_Len := 0;
      if Data'Length = 0 then
         return;
      end if;
      I := Data'First;
      while I <= Data'Last loop
         B0 := Character'Pos (Data (I));
         Have1 := I < Data'Last;
         Have2 := Have1 and then I + 1 < Data'Last;
         B1 := (if Have1 then Character'Pos (Data (I + 1)) else 0);
         B2 := (if Have2 then Character'Pos (Data (I + 2)) else 0);
         Out_Text (O + 1) :=
           B64_Alphabet (B0 / 4 + 1);
         Out_Text (O + 2) :=
           B64_Alphabet ((B0 mod 4) * 16 + B1 / 16 + 1);
         Out_Text (O + 3) :=
           (if Have1
            then B64_Alphabet ((B1 mod 16) * 4 + B2 / 64 + 1)
            else '=');
         Out_Text (O + 4) :=
           (if Have2 then B64_Alphabet (B2 mod 64 + 1) else '=');
         O := O + 4;
         I := I + 3;
      end loop;
      Out_Len := O;
   end B64_Encode;

   --  Derive one value's single view (everything but base64offset).
   --  Fatal means L.Error was set and SV must be ignored. Callers
   --  only pass real single-view tokens here.
   procedure Derive_Single
     (L     : in out Loader;
      Token : E.Modifier_Kind;
      Raw   : String;
      Loc   : Natural;
      SV    : out E.Single_View;
      Fatal : out Boolean)
   is
   begin
      Fatal := False;
      SV.Has_Alt := False;
      SV.Dash_N := 0;
      SV.Dash_At := [others => 0];
      case Token is
         when E.Mod_Windash =>
            --  pySigma \B[-/]\b: dash/slash whose next character is a
            --  word character and which is first or follows a
            --  non-word character. Positions are 1-based over Raw.
            for I in Raw'Range loop
               if Raw (I) = '-' or else Raw (I) = '/' then
                  declare
                     Next_Word : constant Boolean :=
                       I < Raw'Last and then Is_Word_Char (Raw (I + 1));
                     Prev_OK   : constant Boolean :=
                       I = Raw'First
                       or else not Is_Word_Char (Raw (I - 1));
                  begin
                     if Next_Word and then Prev_OK then
                        if SV.Dash_N = E.Max_Dash_Places then
                           --  pySigma rejects >3 the same way.
                           Fail (L, Load_Bad_Value, Loc);
                           Fatal := True;
                           return;
                        end if;
                        SV.Dash_N := SV.Dash_N + 1;
                        SV.Dash_At (SV.Dash_N) := I - Raw'First + 1;
                     end if;
                  end;
               end if;
            end loop;
         when E.Mod_Wide | E.Mod_UTF16LE | E.Mod_UTF16BE | E.Mod_UTF16 =>
            declare
               Buf  : String (1 .. Limits.Default_View_Length);
               K    : Natural := 0;
               Need : constant Natural :=
                 2 * Raw'Length
                 + (if Token = E.Mod_UTF16 then 2 else 0);
            begin
               if Need > Buf'Length then
                  Fail (L, Load_Too_Long, Loc);
                  Fatal := True;
                  return;
               end if;
               for I in Raw'Range loop
                  if Character'Pos (Raw (I)) > 127 then
                     --  pySigma raises on non-ASCII wide input too.
                     Fail (L, Load_Bad_Value, Loc);
                     Fatal := True;
                     return;
                  end if;
               end loop;
               if Token = E.Mod_UTF16 then
                  --  UTF-16LE BOM (FF FE), like pySigma's U+FEFF.
                  Buf (1) := Character'Val (16#FF#);
                  Buf (2) := Character'Val (16#FE#);
                  K := 2;
               end if;
               for I in Raw'Range loop
                  if Token = E.Mod_UTF16BE then
                     Buf (K + 1) := Character'Val (0);
                     Buf (K + 2) := Raw (I);
                  else
                     Buf (K + 1) := Raw (I);
                     Buf (K + 2) := Character'Val (0);
                  end if;
                  K := K + 2;
               end loop;
               declare
                  R : constant E.View_Result :=
                    E.To_View_Text (Buf (1 .. K));
               begin
                  if not R.Ok then
                     Fail (L, Load_Too_Long, Loc);
                     Fatal := True;
                     return;
                  end if;
                  SV.Has_Alt := True;
                  SV.Alt := R.Value;
               end;
            end;
         when E.Mod_Base64 =>
            declare
               Buf : String (1 .. 4 * ((Raw'Length + 2) / 3));
               Len : Natural;
               R   : E.View_Result;
            begin
               B64_Encode (Raw, Buf, Len);
               R := E.To_View_Text (Buf (1 .. Len));
               if not R.Ok then
                  Fail (L, Load_Too_Long, Loc);
                  Fatal := True;
                  return;
               end if;
               SV.Has_Alt := True;
               SV.Alt := R.Value;
            end;
         when others =>
            --  base64offset has its own derivation; anything else
            --  never reaches here (callers check the token first).
            Fail (L, Load_Internal, Loc);
            Fatal := True;
            return;
      end case;
   end Derive_Single;

   --  base64offset fans one SINGLE value into three alternatives
   --  (exact pySigma 2.1.0 construction: prepend 0/1/2 spaces,
   --  encode, cut per (len + i) mod 3 with starts (0,2,3) and
   --  drops (0,3,2)). Lists with it are rejected by the caller.
   procedure Derive_Offset
     (L    : in out Loader;
      Raw  : String;
      Loc  : Natural;
      Alts : out E.Offset_Alts;
      Fatal : out Boolean)
   is
      Starts : constant array (0 .. 2) of Natural := [0, 2, 3];
      Drops  : constant array (0 .. 2) of Natural := [0, 3, 2];
   begin
      Fatal := False;
      for J in 0 .. 2 loop
         declare
            Pad  : String (1 .. J + Raw'Length);
            Enc  : String (1 .. 4 * ((Pad'Length + 2) / 3));
            ELen : Natural;
            S1   : constant Natural := Starts (J) + 1;
            E1   : Natural;
            R    : E.View_Result;
         begin
            Pad (1 .. J) := [others => ' '];
            Pad (J + 1 .. Pad'Last) := Raw;
            B64_Encode (Pad, Enc, ELen);
            E1 := ELen - Drops (J);
            if S1 > E1 then
               R := E.To_View_Text ("");
            else
               R := E.To_View_Text (Enc (S1 .. E1));
            end if;
            if not R.Ok then
               Fail (L, Load_Too_Long, Loc);
               Fatal := True;
               return;
            end if;
            Alts (J + 1) := R.Value;
         end;
      end loop;
   end Derive_Offset;

   --  Split "CommandLine|windash|contains" into field name + modifiers.
   procedure Parse_Field_Key
     (L         : in out Loader;
      Key       : String;
      Loc       : Natural;
      Field     : out E.Field_Name;
      Mods      : out E.Modifier_Set;
      Supported : out Boolean)
   is
      Start : Positive := Key'First;
      Piece : Natural;
      M     : E.Modifier_Kind;
      Ok    : Boolean;
      First : Boolean := True;
   begin
      Field := (Length => 0, Data => [others => ' ']);
      Mods := E.Empty_Modifiers;
      Supported := True;
      for I in Key'Range loop
         if Key (I) = '|' then
            Piece := I - Start;
            if First then
               if Piece = 0
                 or else Start + Piece - 1 > Key'Last
                 or else Piece >
                   Limits.Default_Field_Length
               then
                  Fail (L, Load_Too_Long, Loc);
                  Supported := False;
                  return;
               end if;
               declare
                  R : constant E.Field_Result :=
                    E.To_Field_Name (Key (Start .. Start + Piece - 1));
               begin
                  if not R.Ok then
                     Fail (L, Load_Too_Long, Loc);
                     Supported := False;
                     return;
                  end if;
                  Field := R.Value;
               end;
               First := False;
            else
               M := E.Parse_Modifier (Key (Start .. I - 1));
               if M = E.Mod_Unknown then
                  Fail (L, Load_Unknown_Modifier, Loc);
                  Supported := False;
                  return;
               end if;
               E.Add_Modifier (Mods, M, Ok);
               if not Ok then
                  Fail (L, Load_Too_Many_Modifiers, Loc);
                  Supported := False;
                  return;
               end if;
            end if;
            Start := I + 1;
         end if;
      end loop;
      if First then
         declare
            R : constant E.Field_Result := E.To_Field_Name (Key);
         begin
            if not R.Ok then
               Fail (L, Load_Too_Long, Loc);
               Supported := False;
               return;
            end if;
            Field := R.Value;
         end;
      else
         if Start > Key'Last then
            Fail (L, Load_Unknown_Modifier, Loc);
            Supported := False;
            return;
         end if;
         M := E.Parse_Modifier (Key (Start .. Key'Last));
         if M = E.Mod_Unknown then
            Fail (L, Load_Unknown_Modifier, Loc);
            Supported := False;
            return;
         end if;
         E.Add_Modifier (Mods, M, Ok);
         if not Ok then
            Fail (L, Load_Too_Many_Modifiers, Loc);
            Supported := False;
            return;
         end if;
      end if;
   end Parse_Field_Key;

   procedure Append_Field
     (L : in out Loader; Sel : Natural; F : E.Field_Constraint; Loc : Natural)
   is
      S : E.Selection renames L.Rule.Selections (Sel);
   begin
      if not E.Can_Add_Field (S) then
         Fail (L, Load_Too_Many_Fields, Loc);
         return;
      end if;
      S.Field_Count := S.Field_Count + 1;
      S.Fields (S.Field_Count) := F;
   end Append_Field;

   --  Build one field constraint from a scalar YAML value. Plain-style
   --  integers (EventID: 4728) become E_Int; quoted or non-numeric
   --  scalars become E_Text. Chains holding re/wildcard become
   --  E_Pattern so the core fails closed with Unsupported.
   --------------------------------
   --  Pattern compiler (P3a) --
   --------------------------------
   --  Thompson NFA construction over the bytecode the core VM
   --  executes. Glob (with implicit-wildcard routing) and the spec
   --  PCRE subset (literals, . ^$, * + ? {n,m}, classes with ranges
   --  and negation, alternation, grouping) compile here; anything
   --  outside fails loudly at load: malformed shapes are
   --  Load_Bad_Value, well-formed but out-of-subset constructs
   --  (backreferences, lookarounds, shorthand classes, \b et al)
   --  are Load_Unsupported_Pattern with Detail pointing at the
   --  offending construct. Over-budget programs are Load_Too_Long,
   --  never truncated.
   --  Recursion depth follows group nesting (real rules nest a
   --  handful deep); depth beyond Max_Parse_Depth is refused as
   --  Too_Long (stack capacity, same family as every capacity).

   Max_Parse_Depth : constant := 256;

   type Pat_Fail_Kind is
     (Pat_Ok, Pat_Too_Long, Pat_Bad_Value, Pat_Unsupported, Pat_Internal);

   Pattern_Error : exception;

   --  Thompson fragment: entry PC (0 = no code emitted yet) plus
   --  the head of the pending-target chain (0 = none). Chain links
   --  live in the 2-byte operand fields of already-emitted
   --  SPLIT/JMPs, so fragments cost two Naturals no matter how
   --  wide the alternation nests. Patching a head of 0 is a no-op
   --  (fall-through to whatever is emitted next).
   type Frag is record
      Start : Natural := 0;
      Outs  : Natural := 0;
   end record;

   function Has_Wildcard (Text : String) return Boolean is
      --  True iff Text holds an unescaped Sigma wildcard. Escape
      --  rules per the rules specification: \*, \? and \\ are
      --  literals; a lone backslash before anything else is itself.
      I : Natural := Text'First;
   begin
      while I <= Text'Last loop
         if Text (I) = '\'
           and then I < Text'Last
           and then Text (I + 1) in '*' | '?' | '\'
         then
            I := I + 2;
         elsif Text (I) = '*' or else Text (I) = '?' then
            return True;
         else
            I := I + 1;
         end if;
      end loop;
      return False;
   end Has_Wildcard;

   procedure Compile_Pattern_Value
     (Text    : String;
      Is_Re   : Boolean;
      Fold    : Boolean;
      ML      : Boolean;
      Dot_All : Boolean;
      Anch_S  : Boolean;
      Anch_E  : Boolean;
      Prog    : out E.NFA_Program;
      Fail    : out Pat_Fail_Kind;
      Where   : out Natural)
   is
      C : E.NFA_Program :=
        (Code         => [others => Character'Val (0)],
         Length       => 0,
         Fold         => Fold,
         Multi_Line   => ML,
         Anchor_Start => Anch_S,
         Anchor_End   => Anch_E);

      procedure Fail_Pattern (Kind : Pat_Fail_Kind; Pos : Natural) is
      begin
         Fail := Kind;
         Where := (if Pos < Text'First then 1
                elsif Pos > Text'Last then Text'Length
                else Pos - Text'First + 1);
         raise Pattern_Error;
      end Fail_Pattern;

      procedure Emit_Byte (B : Character) is
      begin
         if C.Length = Limits.Default_Pattern_Code then
            Fail_Pattern (Pat_Too_Long, 0);
         end if;
         C.Length := C.Length + 1;
         C.Code (C.Length) := B;
      end Emit_Byte;

      procedure Emit_U16 (V : Natural) is
      begin
         if V > 65535 then
            --  Unaddressable jump: only absurd capacities reach it.
            Fail_Pattern (Pat_Too_Long, 0);
         end if;
         Emit_Byte (Character'Val (V / 256));
         Emit_Byte (Character'Val (V mod 256));
      end Emit_U16;

      function Fetch_U16 (Pos : Natural) return Natural is
      begin
         if Pos < 1 or else Pos + 1 > C.Length then
            Fail_Pattern (Pat_Internal, 0);
         end if;
         return Character'Pos (C.Code (Pos)) * 256
           + Character'Pos (C.Code (Pos + 1));
      end Fetch_U16;

      procedure Store_U16 (Pos : Natural; V : Natural) is
      begin
         if Pos < 1 or else Pos + 1 > C.Length then
            Fail_Pattern (Pat_Internal, 0);
         end if;
         C.Code (Pos) := Character'Val (V / 256);
         C.Code (Pos + 1) := Character'Val (V mod 256);
      end Store_U16;

      procedure Patch (Head : Natural; Target : Natural) is
         P : Natural := Head;
         N : Natural := 0;
      begin
         while P /= 0 loop
            N := N + 1;
            if N > Limits.Default_Pattern_Code + 1 then
               Fail_Pattern (Pat_Internal, 0);
            end if;
            if Target > 65535 then
               Fail_Pattern (Pat_Too_Long, 0);
            end if;
            declare
               Next : constant Natural := Fetch_U16 (P);
            begin
               Store_U16 (P, Target);
               P := Next;
            end;
         end loop;
      end Patch;

      procedure Emit_Lit (Ch : Character) is
      begin
         Emit_Byte (E.OC_Lit);
         Emit_Byte ((if Fold then Fold_Char (Ch) else Ch));
      end Emit_Lit;

      --  Returns the field positions holding the two pending
      --  targets (each a single-cell chain), plus the SPLIT pos.
      procedure Emit_Split
        (Pos : out Natural; F1, F2 : out Natural)
      is
      begin
         Pos := C.Length + 1;
         Emit_Byte (E.OC_Split);
         F1 := C.Length + 1;
         Emit_U16 (0);
         F2 := C.Length + 1;
         Emit_U16 (0);
      end Emit_Split;

      --  Returns the JMP pos; the single pending field holds 0.
      procedure Emit_Jmp (Pos : out Natural) is
      begin
         Pos := C.Length + 1;
         Emit_Byte (E.OC_Jmp);
         Emit_U16 (0);
      end Emit_Jmp;

      function Jmp_Cell (Pos : Natural) return Natural is
        (Pos + 1);

      procedure Compile_Glob (Text : String; Start : out Natural) is
         I : Natural := Text'First;
      begin
         Start := 0;
         while I <= Text'Last loop
            if Text (I) = '\'
              and then I < Text'Last
              and then Text (I + 1) in '*' | '?' | '\'
            then
               if Start = 0 then
                  Start := C.Length + 1;
               end if;
               Emit_Lit (Text (I + 1));
               I := I + 2;
            elsif Text (I) = '\' then
               if Start = 0 then
                  Start := C.Length + 1;
               end if;
               Emit_Lit ('\');
               I := I + 1;
            elsif Text (I) = '*' then
               --  Collapse runs: '**' matches exactly what '*' does.
               while I + 1 <= Text'Last and then Text (I + 1) = '*' loop
                  I := I + 1;
               end loop;
               declare
                  S, F1, F2 : Natural;
                  B         : Natural;
                  J         : Natural;
                  Join      : Natural;
               begin
                  Emit_Split (S, F1, F2);
                  if Start = 0 then
                     Start := S;
                  end if;
                  B := C.Length + 1;
                  Emit_Byte (E.OC_Any_NL);
                  Emit_Jmp (J);
                  Join := C.Length + 1;
                  Patch (F1, B);
                  Patch (F2, Join);
                  Patch (Jmp_Cell (J), S);
               end;
               I := I + 1;
            elsif Text (I) = '?' then
               if Start = 0 then
                  Start := C.Length + 1;
               end if;
               Emit_Byte (E.OC_Any_NL);
               I := I + 1;
            else
               if Start = 0 then
                  Start := C.Length + 1;
               end if;
               Emit_Lit (Text (I));
               I := I + 1;
            end if;
         end loop;
      end Compile_Glob;

      procedure Parse_Expr
        (Text : String; Pos : in out Natural; F : out Frag;
         Depth : Natural);
      procedure Parse_Term
        (Text : String; Pos : in out Natural; F : out Frag;
         Depth : Natural);
      procedure Parse_Factor
        (Text : String; Pos : in out Natural; F : out Frag;
         Depth : Natural);
      procedure Parse_One_Atom
        (Text : String; Pos : in out Natural; F : out Frag;
         Is_Assert : out Boolean; Depth : Natural);
      --  Forward declarations: expressions nest (groups), and
      --  {n,m} recompiles a bare atom without its quantifier.

      procedure Star_Of (A : Frag; R : out Frag) is
         --  Exit edges stay pending: only Concat (or the final
         --  patch) knows the continuation. Eager Join targets
         --  would misfire when recompiled copies land between the
         --  wrapper and its continuation (found via '{n,m}').
         S, F1, F2 : Natural;
      begin
         Emit_Split (S, F1, F2);
         if A.Start = 0 then
            Store_U16 (F1, F2);
            R := (Start => S, Outs => F1);
         else
            Patch (F1, A.Start);
            Patch (A.Outs, S);
            R := (Start => S, Outs => F2);
         end if;
      end Star_Of;

      procedure Quest_Of (A : Frag; R : out Frag) is
         S, F1, F2 : Natural;
      begin
         Emit_Split (S, F1, F2);
         if A.Start = 0 then
            Store_U16 (F1, F2);
            R := (Start => S, Outs => F1);
         else
            Patch (F1, A.Start);
            --  The atom's exits join the pending chain: the
            --  continuation is not known yet.
            Store_U16 (F2, A.Outs);
            R := (Start => S, Outs => F2);
         end if;
      end Quest_Of;

      procedure Plus_Of (A : Frag; R : out Frag) is
         S, F1, F2 : Natural;
      begin
         Emit_Split (S, F1, F2);
         if A.Start = 0 then
            Store_U16 (F1, F2);
            R := (Start => S, Outs => F1);
         else
            Patch (F1, A.Start);
            Patch (A.Outs, S);
            R := (Start => S, Outs => F2);
         end if;
      end Plus_Of;

      procedure Concat (A, B : Frag; R : out Frag) is
      begin
         Patch (A.Outs, (if B.Start = 0 then C.Length + 1 else B.Start));
         R := (Start => (if A.Start = 0 then B.Start else A.Start),
                Outs  => B.Outs);
      end Concat;

      procedure Alt_Or (A, B : Frag; R : out Frag) is
         --  Regex '|': an empty side means "or empty", i.e. the
         --  other side made optional. Pending exits chain through
         --  the join jump; nothing targets virtual positions.
         S, F1, F2 : Natural;
         J         : Natural;
      begin
         if A.Start = 0 and then B.Start = 0 then
            R := (Start => 0, Outs => 0);
            return;
         elsif A.Start = 0 then
            Quest_Of (B, R);
            return;
         elsif B.Start = 0 then
            Quest_Of (A, R);
            return;
         end if;
         Emit_Split (S, F1, F2);
         Patch (F1, A.Start);
         Emit_Jmp (J);
         Patch (A.Outs, J);
         Patch (F2, B.Start);
         Store_U16 (Jmp_Cell (J), B.Outs);
         R := (Start => S, Outs => Jmp_Cell (J));
      end Alt_Or;

      procedure Alt_Union (A, B : Frag; R : out Frag) is
         --  Class ranges: an empty side is the identity, never an
         --  optional. Only used for class ranges, which are never
         --  empty, so the empty arms are defensive.
         S, F1, F2 : Natural;
         J         : Natural;
      begin
         if A.Start = 0 then
            R := B;
            return;
         elsif B.Start = 0 then
            R := A;
            return;
         end if;
         Emit_Split (S, F1, F2);
         Patch (F1, A.Start);
         Emit_Jmp (J);
         Patch (A.Outs, J);
         Patch (F2, B.Start);
         Store_U16 (Jmp_Cell (J), B.Outs);
         R := (Start => S, Outs => Jmp_Cell (J));
      end Alt_Union;

      procedure Emit_Anchor (Op : Character; R : out Frag) is
         S : Natural;
         J : Natural;
      begin
         S := C.Length + 1;
         Emit_Byte (Op);
         Emit_Jmp (J);
         R := (Start => S, Outs => Jmp_Cell (J));
      end Emit_Anchor;

      procedure Parse_Escape_Literal
        (Text : String; Pos : in out Natural; Ch : out Character)
      is
         E : Character;
      begin
         --  Pos is on the backslash; Last is checked by callers.
         E := Text (Pos + 1);
         case E is
            when '.' | '*' | '+' | '?' | '{' | '}' | '[' | ']'
              | '(' | ')' | '|' | '^' | '$' | '\' =>
               Ch := E;
               Pos := Pos + 2;
            when 'n' =>
               Ch := ASCII.LF;
               Pos := Pos + 2;
            when 't' =>
               Ch := ASCII.HT;
               Pos := Pos + 2;
            when 'r' =>
               Ch := ASCII.CR;
               Pos := Pos + 2;
            when '0' =>
               Ch := Character'Val (0);
               Pos := Pos + 2;
            when others =>
               Fail_Pattern (Pat_Unsupported, Pos);
         end case;
      end Parse_Escape_Literal;

      procedure Parse_Class
        (Text : String; Pos : in out Natural; F : out Frag)
      is
         --  Ranges are collected first so negated multi-range
         --  classes can compile to the ASCII gap ranges. A class
         --  holds at most one range per consumed character, so the
         --  table (sized by the text bound) cannot overflow.
         type Range_Rec is record
            Lo, Hi : Character := Character'Val (0);
         end record;
         Ranges : array (1 .. Limits.Default_Pattern_Length) of Range_Rec;
         Count  : Natural := 0;
         Neg    : Boolean := False;
         First_Item : Boolean := True;

         procedure Add_Range (Lo, Hi : Character) is
         begin
            if Lo > Hi then
               Fail_Pattern (Pat_Bad_Value, Pos);
            end if;
            Count := Count + 1;
            Ranges (Count) := (Lo => Lo, Hi => Hi);
         end Add_Range;

         procedure Sort_Ranges is
            Tmp : Range_Rec;
            J   : Natural;
         begin
            for I in 2 .. Count loop
               Tmp := Ranges (I);
               J := I;
               while J > 1 and then Ranges (J - 1).Lo > Tmp.Lo loop
                  Ranges (J) := Ranges (J - 1);
                  J := J - 1;
               end loop;
               Ranges (J) := Tmp;
            end loop;
         end Sort_Ranges;

         procedure Emit_Cls_Frag (Lo, Hi : Character; R : out Frag) is
            S : Natural;
            J : Natural;
         begin
            S := C.Length + 1;
            Emit_Byte (E.OC_Cls);
            Emit_Byte (Lo);
            Emit_Byte (Hi);
            Emit_Jmp (J);
            R := (Start => S, Outs => Jmp_Cell (J));
         end Emit_Cls_Frag;

         procedure Emit_Never (R : out Frag) is
            --  Matches nothing: both split edges die past the end.
            S, F1, F2 : Natural;
         begin
            Emit_Split (S, F1, F2);
            Store_U16 (F1, F2);
            Store_U16 (F2, 0);
            R := (Start => S, Outs => F1);
         end Emit_Never;

      begin
         --  Pos is on '['.
         Pos := Pos + 1;
         if Pos <= Text'Last and then Text (Pos) = '^' then
            Neg := True;
            Pos := Pos + 1;
         end if;
         while Pos <= Text'Last loop
            exit when Text (Pos) = ']' and then not First_Item;
            --  A ']' in first position is a literal member (PCRE):
            --  '[]a]' reads as ']' plus the class '[a]'.
            if First_Item and then Text (Pos) = ']' then
               Add_Range (']', ']');
               Pos := Pos + 1;
               First_Item := False;
            else
            declare
               Lo : Character;
            begin
               if Text (Pos) = '\' then
                  if Pos = Text'Last then
                     Fail_Pattern (Pat_Bad_Value, Pos);
                  end if;
                  Parse_Escape_Literal (Text, Pos, Lo);
               else
                  Lo := Text (Pos);
                  Pos := Pos + 1;
               end if;
               if Pos + 1 <= Text'Last
                 and then Text (Pos) = '-'
                 and then Text (Pos + 1) /= ']'
               then
                  declare
                     Hi : Character;
                  begin
                     Pos := Pos + 1;
                     if Text (Pos) = '\' then
                        if Pos = Text'Last then
                           Fail_Pattern (Pat_Bad_Value, Pos);
                        end if;
                        Parse_Escape_Literal (Text, Pos, Hi);
                     else
                        Hi := Text (Pos);
                        Pos := Pos + 1;
                     end if;
                     Add_Range (Lo, Hi);
                  end;
               else
                  Add_Range (Lo, Lo);
               end if;
               First_Item := False;
            end;
            end if;
         end loop;
         if Pos > Text'Last then
            Fail_Pattern (Pat_Bad_Value, Text'Last);
         end if;
         Pos := Pos + 1;
         if Count = 0 then
            --  Unreachable: the loop always banks at least the
            --  ']'-first literal before running out, so an empty
            --  class means the ']' above closed nothing... kept as
            --  defence in depth (PCRE rejects the empty class).
            Fail_Pattern (Pat_Bad_Value, Pos);
         end if;
         if not Neg then
            declare
               Acc    : Frag := (Start => 0, Outs => 0);
               R      : Frag;
               Merged : Frag;
            begin
               for I in 1 .. Count loop
                  Emit_Cls_Frag (Ranges (I).Lo, Ranges (I).Hi, R);
                  Alt_Union (Acc, R, Merged);
                  Acc := Merged;
               end loop;
               F := Acc;
            end;
         elsif Count = 1 then
            declare
               S : Natural;
               J : Natural;
            begin
               S := C.Length + 1;
               Emit_Byte (E.OC_NCls);
               Emit_Byte (Ranges (1).Lo);
               Emit_Byte (Ranges (1).Hi);
               Emit_Jmp (J);
               F := (Start => S, Outs => Jmp_Cell (J));
            end;
         else
            --  Negated union: compile the ASCII gaps between the
            --  sorted ranges. LF matches exactly when it falls in a
            --  gap, like every other character.
            declare
               Acc     : Frag := (Start => 0, Outs => 0);
               Covered : Integer := -1;
               R       : Frag;
               Merged  : Frag;
            begin
               Sort_Ranges;
               for I in 1 .. Count loop
                  declare
                     Lo : constant Integer :=
                       Character'Pos (Ranges (I).Lo);
                     Hi : constant Integer :=
                       Character'Pos (Ranges (I).Hi);
                  begin
                     if Lo > Covered + 1 then
                        Emit_Cls_Frag
                          (Character'Val (Covered + 1),
                           Character'Val (Lo - 1), R);
                        Alt_Union (Acc, R, Merged);
                        Acc := Merged;
                     end if;
                     if Hi > Covered then
                        Covered := Hi;
                     end if;
                  end;
               end loop;
               if Covered < 255 then
                  Emit_Cls_Frag
                    (Character'Val (Covered + 1),
                     Character'Val (255), R);
                  Alt_Union (Acc, R, Merged);
                  Acc := Merged;
               end if;
               if Acc.Start = 0 then
                  Emit_Never (Acc);
               end if;
               F := Acc;
            end;
         end if;
      end Parse_Class;

      procedure Parse_One_Atom
        (Text : String; Pos : in out Natural; F : out Frag;
         Is_Assert : out Boolean; Depth : Natural)
      is
         S : Natural;
         J : Natural;
      begin
         Is_Assert := False;
         if Pos > Text'Last then
            Fail_Pattern (Pat_Internal, Pos);
         end if;
         case Text (Pos) is
            when '(' =>
               Pos := Pos + 1;
               Parse_Expr (Text, Pos, F, Depth + 1);
               if Pos > Text'Last or else Text (Pos) /= ')' then
                  Fail_Pattern (Pat_Bad_Value, Pos);
               end if;
               Pos := Pos + 1;
            when '[' =>
               Parse_Class (Text, Pos, F);
            when '\' =>
               if Pos = Text'Last then
                  Fail_Pattern (Pat_Bad_Value, Pos);
               end if;
               declare
                  Ch : Character;
               begin
                  Parse_Escape_Literal (Text, Pos, Ch);
                  S := C.Length + 1;
                  Emit_Lit (Ch);
                  Emit_Jmp (J);
                  F := (Start => S, Outs => Jmp_Cell (J));
               end;
            when '.' =>
               S := C.Length + 1;
               Emit_Byte ((if Dot_All then E.OC_Any_NL else E.OC_Any));
               Emit_Jmp (J);
               F := (Start => S, Outs => Jmp_Cell (J));
               Pos := Pos + 1;
            when '^' =>
               Emit_Anchor (E.OC_Begin, F);
               Is_Assert := True;
               Pos := Pos + 1;
            when '$' =>
               Emit_Anchor (E.OC_End, F);
               Is_Assert := True;
               Pos := Pos + 1;
            when '*' | '+' | '?' =>
               --  A quantifier with no operand is malformed
               --  (PCRE errors the same way).
               Fail_Pattern (Pat_Bad_Value, Pos);
            when '{' | '|' | ')' =>
               --  '{' opens no valid quantifier here (no preceding
               --  atom), so it is a literal; '|' and ')' never
               --  reach the atom parser from well-formed callers,
               --  and read literally if they do.
               S := C.Length + 1;
               Emit_Lit (Text (Pos));
               Emit_Jmp (J);
               F := (Start => S, Outs => Jmp_Cell (J));
               Pos := Pos + 1;
            when others =>
               S := C.Length + 1;
               Emit_Lit (Text (Pos));
               Emit_Jmp (J);
               F := (Start => S, Outs => Jmp_Cell (J));
               Pos := Pos + 1;
         end case;
      end Parse_One_Atom;

      procedure Parse_Brace
        (Text : String; Pos : in out Natural; N : out Natural;
         Has_M : out Boolean; Open : out Boolean; M : out Natural;
         Valid : out Boolean)
      is
         --  Lookahead for '{n}', '{n,}', '{n,m}' at Pos (on '{').
         --  Never consumes on invalid forms: the '{' stays a
         --  literal for the next factor. Counts clamp at a million;
         --  the code budget aborts long before that matters.
         --  '{n,}' (Open) means n or more; n > m is not a valid
         --  form and falls back to a literal '{' (PCRE-lenient).
         J : Natural;
      begin
         Valid := False;
         N := 0;
         Has_M := False;
         Open := False;
         M := 0;
         J := Pos + 1;
         if J > Text'Last or else Text (J) not in '0' .. '9' then
            return;
         end if;
         while J <= Text'Last and then Text (J) in '0' .. '9' loop
            if N <= 999_999 then
               N := N * 10 + (Character'Pos (Text (J)) - Character'Pos ('0'));
            end if;
            J := J + 1;
         end loop;
         if J <= Text'Last and then Text (J) = ',' then
            Has_M := True;
            J := J + 1;
            if J > Text'Last or else Text (J) not in '0' .. '9' then
               Open := True;
            else
               while J <= Text'Last and then Text (J) in '0' .. '9' loop
                  if M <= 999_999 then
                     M := M * 10
                       + (Character'Pos (Text (J)) - Character'Pos ('0'));
                  end if;
                  J := J + 1;
               end loop;
            end if;
         end if;
         if J <= Text'Last and then Text (J) = '}'
           and then (not Has_M or else Open or else M >= N)
         then
            Valid := True;
            Pos := J + 1;
         end if;
      end Parse_Brace;

      procedure Parse_Factor
        (Text : String; Pos : in out Natural; F : out Frag;
         Depth : Natural)
      is
         Atom_First : Natural;
         Atom_Len_Before : Natural;
         Atom_Last  : Natural;
         A          : Frag;
         Is_Assert  : Boolean;
         Quantified : Boolean := False;
         R          : Frag;
      begin
         Atom_First := Pos;
         Atom_Len_Before := C.Length;
         Parse_One_Atom (Text, Pos, A, Is_Assert, Depth);
         Atom_Last := Pos - 1;
         F := A;
         if Pos <= Text'Last
           and then Text (Pos) in '*' | '+' | '?'
         then
            if Is_Assert then
               Fail_Pattern (Pat_Bad_Value, Pos);
            end if;
            if Text (Pos) = '*' then
               Star_Of (A, R);
            elsif Text (Pos) = '+' then
               Plus_Of (A, R);
            else
               Quest_Of (A, R);
            end if;
            F := R;
            Quantified := True;
            Pos := Pos + 1;
            if Pos <= Text'Last and then Text (Pos) in '*' | '+' | '?' then
               --  Lazy/possessive ('*?', '*+') are outside the
               --  spec subset; stacked quantifiers are malformed.
               Fail_Pattern (Pat_Bad_Value, Pos);
            end if;
         end if;
         if Pos <= Text'Last and then Text (Pos) = '{' then
            declare
               N     : Natural;
               Has_M : Boolean;
               Open  : Boolean;
               M     : Natural;
               Valid : Boolean;
            begin
               Parse_Brace (Text, Pos, N, Has_M, Open, M, Valid);
                if Valid then
                  if Is_Assert or else Quantified then
                     Fail_Pattern (Pat_Bad_Value, Pos);
                  end if;
                  if A.Start = 0 then
                     F := (Start => 0, Outs => 0);
                  else
                     --  The atom above already emitted one copy;
                     --  truncate it and re-emit exactly the copies
                     --  needed. Truncation is sound: nothing else
                     --  can reference the discarded tail (pending
                     --  joins into it point at its first byte, where
                     --  the first copy lands anyway).
                     C.Length := Atom_Len_Before;
                     declare
                        Acc     : Frag := (Start => 0, Outs => 0);
                        Copy    : Frag;
                        Starred : Frag;
                        Quested : Frag;
                        Dummy   : Boolean;
                        Tmp     : Frag;
                        P_Saved : Natural;
                     begin
                        --  Mandatory copies.
                        for K in 1 .. N loop
                           P_Saved := Pos;
                           Pos := Atom_First;
                           Parse_One_Atom
                             (Text, Pos, Copy, Dummy, Depth);
                           if Pos /= Atom_Last + 1 then
                              Fail_Pattern (Pat_Internal, Pos);
                           end if;
                           Pos := P_Saved;
                           Concat (Acc, Copy, Tmp);
                           Acc := Tmp;
                        end loop;
                        --  Open tail ('{n,}') or optional tail.
                        if Open then
                           P_Saved := Pos;
                           Pos := Atom_First;
                           Parse_One_Atom
                             (Text, Pos, Copy, Dummy, Depth);
                           if Pos /= Atom_Last + 1 then
                              Fail_Pattern (Pat_Internal, Pos);
                           end if;
                           Pos := P_Saved;
                           Star_Of (Copy, Starred);
                           Concat (Acc, Starred, Tmp);
                           Acc := Tmp;
                        else
                           declare
                              Extra : constant Natural :=
                                (if Has_M then M - N else 0);
                           begin
                              for K in 1 .. Extra loop
                                 P_Saved := Pos;
                                 Pos := Atom_First;
                                 Parse_One_Atom
                                   (Text, Pos, Copy, Dummy, Depth);
                                 if Pos /= Atom_Last + 1 then
                                    Fail_Pattern (Pat_Internal, Pos);
                                 end if;
                                 Pos := P_Saved;
                                 Quest_Of (Copy, Quested);
                                 Concat (Acc, Quested, Tmp);
                                 Acc := Tmp;
                              end loop;
                           end;
                        end if;
                        F := Acc;
                     end;
                  end if;
               end if;
            end;
         end if;
      end Parse_Factor;

      procedure Parse_Term
        (Text : String; Pos : in out Natural; F : out Frag;
         Depth : Natural)
      is
         Acc : Frag := (Start => 0, Outs => 0);
         G   : Frag;
         Tmp : Frag;
      begin
         while Pos <= Text'Last
           and then Text (Pos) /= ')'
           and then Text (Pos) /= '|'
         loop
            Parse_Factor (Text, Pos, G, Depth);
            Concat (Acc, G, Tmp);
            Acc := Tmp;
         end loop;
         F := Acc;
      end Parse_Term;

      procedure Parse_Expr
        (Text : String; Pos : in out Natural; F : out Frag;
         Depth : Natural)
      is
         Acc : Frag;
         G   : Frag;
         Tmp : Frag;
      begin
         if Depth > Max_Parse_Depth then
            Fail_Pattern (Pat_Too_Long, Pos);
         end if;
         Parse_Term (Text, Pos, Acc, Depth);
         while Pos <= Text'Last and then Text (Pos) = '|' loop
            Pos := Pos + 1;
            Parse_Term (Text, Pos, G, Depth);
            Alt_Or (Acc, G, Tmp);
            Acc := Tmp;
         end loop;
         F := Acc;
      end Parse_Expr;

   begin
      Fail := Pat_Ok;
      Where := 0;
      Prog := (others => <>);
      if Text'Length > Limits.Default_Pattern_Length then
         Fail := Pat_Too_Long;
         return;
      end if;
      declare
         Pos : Natural := Text'First;
         Top : Frag;
         Entry_Jmp : Natural;
      begin
         --  Position 1 is the VM entry by convention, but the
         --  logical entry only emerges at the end (leading
         --  quantifiers and alternations emit code first), so
         --  reserve an entry jump up front and patch it last.
         Emit_Jmp (Entry_Jmp);
         if Is_Re then
            Parse_Expr (Text, Pos, Top, 0);
            while Pos <= Text'Last loop
               --  Only ')' can stop a top-level expression; it
               --  reads literally (PCRE).
               if Text (Pos) /= ')' then
                  Fail_Pattern (Pat_Internal, Pos);
               end if;
               declare
                  Lit  : Frag;
                  Cont : Frag;
                  Tmp  : Frag;
                  S, J : Natural;
               begin
                  S := C.Length + 1;
                  Emit_Lit (')');
                  Emit_Jmp (J);
                  Lit := (Start => S, Outs => Jmp_Cell (J));
                  Concat (Top, Lit, Tmp);
                  Pos := Pos + 1;
                  Parse_Expr (Text, Pos, Cont, 0);
                  Concat (Tmp, Cont, Top);
               end;
            end loop;
         else
            declare
               Start : Natural;
            begin
               Compile_Glob (Text, Start);
               Top := (Start => Start, Outs => 0);
            end;
         end if;
         declare
            Match_Pos : Natural;
         begin
            Match_Pos := C.Length + 1;
            Emit_Byte (E.OC_Match);
            Patch (Top.Outs, Match_Pos);
            Patch (Jmp_Cell (Entry_Jmp),
                   (if Top.Start = 0 then Match_Pos else Top.Start));
         end;
         Prog :=
           (Code         => C.Code,
            Length       => C.Length,
            Fold         => Fold,
            Multi_Line   => ML,
            Anchor_Start => Anch_S,
            Anchor_End   => Anch_E);
      end;
   exception
      when Pattern_Error =>
         Prog := (others => <>);
   end Compile_Pattern_Value;

   function Unescape_Value (Text : String) return String is
      --  Sigma backslash escapes (rules specification): \*, \? and
      --  \\ collapse to their second character; a lone backslash
      --  stays itself. Applied to literal (non-pattern) values so
      --  'a\*b' denotes a*b; pattern compilation handles escapes
      --  itself and always sees the raw text.
      Buf : String (1 .. Text'Length + 1);
      N   : Natural := 0;
      I   : Natural := Text'First;
   begin
      while I <= Text'Last loop
         if Text (I) = '\'
           and then I < Text'Last
           and then Text (I + 1) in '*' | '?' | '\'
         then
            N := N + 1;
            Buf (N) := Text (I + 1);
            I := I + 2;
         else
            N := N + 1;
            Buf (N) := Text (I);
            I := I + 1;
         end if;
      end loop;
      return Buf (1 .. N);
   end Unescape_Value;

   function Is_Integer_Text (Text : String) return Boolean is
      --  Probe mirroring Add_List_Item's classification: a plain
      --  scalar is an integer iff Integer'Value accepts it.
   begin
      return (Integer'Value (Text) = 0) or else True;
   exception
      when Constraint_Error =>
         return False;
   end Is_Integer_Text;

   procedure Pattern_Flags
     (Mods   : E.Modifier_Set;
      Is_Re  : Boolean;
      Fold   : out Boolean;
      ML     : out Boolean;
      Dot    : out Boolean;
      Anch_S : out Boolean;
      Anch_E : out Boolean)
   is
      Has_Anchor : constant Boolean :=
        E.Has_Modifier (Mods, E.Mod_Contains)
        or else E.Has_Modifier (Mods, E.Mod_Startswith)
        or else E.Has_Modifier (Mods, E.Mod_Endswith);
   begin
      --  Case: Sigma matches case-insensitively unless `cased`;
      --  `re` is case-sensitive unless `i`. The chain gate already
      --  refused `cased` + `i`.
      Fold := (Is_Re and then E.Has_Modifier (Mods, E.Mod_Re_I))
        or else ((not Is_Re)
          and then not E.Has_Modifier (Mods, E.Mod_Cased));
      ML := Is_Re and then E.Has_Modifier (Mods, E.Mod_Re_M);
      Dot := (not Is_Re) or else E.Has_Modifier (Mods, E.Mod_Re_S);
      if not Has_Anchor then
         --  Bare glob anchors both ends; bare `re` searches
         --  (explicit ^$ still assert inside the pattern).
         Anch_S := not Is_Re;
         Anch_E := not Is_Re;
      else
         Anch_S := E.Has_Modifier (Mods, E.Mod_Startswith);
         Anch_E := E.Has_Modifier (Mods, E.Mod_Endswith);
      end if;
   end Pattern_Flags;

   procedure Map_Pattern_Fail
     (L : in out Loader; Kind : Pat_Fail_Kind; Loc : Natural)
   is
   begin
      case Kind is
         when Pat_Ok =>
            null;
         when Pat_Too_Long =>
            Fail (L, Load_Too_Long, Loc);
         when Pat_Bad_Value =>
            Fail (L, Load_Bad_Value, Loc);
         when Pat_Unsupported =>
            Fail (L, Load_Unsupported_Pattern, Loc);
         when Pat_Internal =>
            Fail (L, Load_Internal, Loc);
      end case;
   end Map_Pattern_Fail;

    function Template_Shape_Ok (Text : String) return Boolean is
      --  `%name%` span check for `expand` templates (SPEC P3b
      --  "Placeholder lexical rules"): a `%` immediately followed by
      --  a name character opens a span that must close over
      --  1 .. Max_Field_Length `[A-Za-z0-9_]` characters, else the
      --  template is malformed (Load_Bad_Value). Any other `%`
      --  (trailing, `%%`, `%` before punctuation) stays literal,
      --  matching the core's literal fallback for hand-built rules.
      --  There is no `%` escape: `\%` keeps the backslash (values
      --  store raw, like patterns) and the `%` still opens a span.
      P : Natural := Text'First;
    begin
      while P <= Text'Last loop
         if Text (P) = '%'
           and then P < Text'Last
           and then Text (P + 1) in 'A' .. 'Z' | 'a' .. 'z'
                                      | '0' .. '9' | '_'
         then
            declare
               Q : Natural := P + 1;
               N : Natural := 0;
            begin
               while Q <= Text'Last
                 and then Text (Q) in 'A' .. 'Z' | 'a' .. 'z'
                                                | '0' .. '9' | '_'
               loop
                  N := N + 1;
                  Q := Q + 1;
                  exit when N > Limits.Default_Field_Length;
               end loop;
               if N > Limits.Default_Field_Length
                 or else Q > Text'Last
                 or else Text (Q) /= '%'
               then
                  return False;
               end if;
               P := Q + 1;
            end;
         else
            P := P + 1;
         end if;
      end loop;
      return True;
    end Template_Shape_Ok;

    procedure Add_Scalar_Field
     (L       : in out Loader;
      Sel     : Natural;
      Key     : String;
      Text    : String;
      Is_Plain : Boolean;
      Loc     : Natural)
   is
      Field : E.Field_Name;
      Mods  : E.Modifier_Set;
      OK    : Boolean;
      F     : E.Field_Constraint;
      Wants_Pattern : Boolean;
      VT    : E.Modifier_Kind;
      CT    : E.Modifier_Kind;
      Time_Op : E.Modifier_Kind;
      Has_CIDR : Boolean;
      Has_Ref  : Boolean;
      Has_Exp  : Boolean;
      VW    : E.Single_View;
      Fatal : Boolean;
   begin
      Parse_Field_Key (L, Key, Loc, Field, Mods, OK);
      if not OK then
         return;
      end if;
      if not E.Chain_Supported (Mods) then
         Fail (L, Load_Unsupported_Chain, Loc);
         return;
      end if;
      if E.Has_Modifier (Mods, E.Mod_Exists) then
         --  `exists` is standalone with a boolean value; anything else
         --  is a malformed rule, rejected here rather than guessed at.
         if Mods.Count /= 1 then
            Fail (L, Load_Bad_Value, Loc);
            return;
         end if;
         if Same_Folded (Text, "true") then
            F := (Field => Field, Modifiers => Mods,
                  Expected => (Kind => E.E_Int, Int_Value => 1),
                  Views => (others => <>));
         elsif Same_Folded (Text, "false") then
            F := (Field => Field, Modifiers => Mods,
                  Expected => (Kind => E.E_Int, Int_Value => 0),
                  Views => (others => <>));
         else
            Fail (L, Load_Bad_Value, Loc);
            return;
         end if;
         Append_Field (L, Sel, F, Loc);
         return;
      end if;
      Has_Ref := E.Has_Modifier (Mods, E.Mod_Fieldref);
      Has_Exp := E.Has_Modifier (Mods, E.Mod_Expand);
      Wants_Pattern := False;
      for I in 1 .. Mods.Count loop
         if Mods.Items (I) in E.Mod_Re | E.Mod_Re_I | E.Mod_Re_M
           | E.Mod_Re_S | E.Mod_Wildcard
         then
            Wants_Pattern := True;
         end if;
      end loop;
      if not Wants_Pattern and then not Has_Ref and then not Has_Exp
        and then Has_Wildcard (Text)
      then
         --  Implicit wildcards: an unescaped '*' or '?' in a plain
         --  value already means wildcard in Sigma, so the value
         --  routes to the pattern path even without an `re` token.
         --  Reference/expansion values are structural text (a target
         --  name / a `%name%` template), so wildcard-shaped spans in
         --  them stay literal and match only themselves.
         Wants_Pattern := True;
      end if;
      VT := E.View_Token (Mods);
      CT := E.Comparison_Of (Mods);
      Has_CIDR := E.Has_Modifier (Mods, E.Mod_CIDR);
      if CT /= E.Mod_None and then Has_CIDR then
         --  The loader cannot parse one value two ways; the chain is
         --  refused here rather than guessed at (core gate agrees).
         Fail (L, Load_Unsupported_Chain, Loc);
         return;
      end if;
      if Has_Ref or else Has_Exp then
         --  Reference/expansion values are structural text (a target
         --  field name / a `%name%` template): they never compile
         --  patterns, derive views, compare numerically, or parse
         --  networks, and they never take the plain-integer path
         --  (a numeric-looking target/template still names text).
         --  The core gate refuses the same mixes at match time;
         --  the loader fails them here (SPEC P3b rows).
         if Has_Ref and then Has_Exp then
            Fail (L, Load_Unsupported_Chain, Loc);
            return;
         end if;
         if Wants_Pattern or else VT /= E.Mod_None
           or else CT /= E.Mod_None or else Has_CIDR
         then
            Fail (L, Load_Unsupported_Chain, Loc);
            return;
         end if;
         if Has_Ref then
            declare
               FN : constant E.Field_Result := E.To_Field_Name (Text);
               V  : E.Value_Result;
            begin
               if not FN.Ok or else FN.Value.Length = 0 then
                  Fail (L, Load_Bad_Value, Loc);
                  return;
               end if;
               V := E.To_Value_Text (Text);
               if not V.Ok then
                  Fail (L, Load_Too_Long, Loc);
                  return;
               end if;
               F := (Field => Field, Modifiers => Mods,
                     Expected => (Kind => E.E_Text, Single => V.Value),
                     Views => (others => <>));
               Append_Field (L, Sel, F, Loc);
               return;
            end;
         end if;
         if not Template_Shape_Ok (Text) then
            Fail (L, Load_Bad_Value, Loc);
            return;
         end if;
         declare
            V : constant E.Value_Result := E.To_Value_Text (Text);
         begin
            if not V.Ok then
               Fail (L, Load_Too_Long, Loc);
               return;
            end if;
            F := (Field => Field, Modifiers => Mods,
                  Expected => (Kind => E.E_Text, Single => V.Value),
                  Views => (others => <>));
            Append_Field (L, Sel, F, Loc);
            return;
         end;
      end if;
      Time_Op := E.Time_Of (Mods);
      if Time_Op /= E.Mod_None then
         --  Timestamp parts extract one numeric calendar component
         --  from the event text; the rule value is a bare integer.
         if not Is_Plain or else CT /= E.Mod_None
           or else VT /= E.Mod_None or else Has_CIDR
           or else Has_Ref or else Has_Exp or else Wants_Pattern
         then
            Fail (L, Load_Bad_Integer, Loc);
            return;
         end if;
         begin
            F := (Field => Field, Modifiers => Mods,
                  Expected => (Kind => E.E_Int,
                               Int_Value => Integer'Value (Text)),
                  Views => (others => <>));
            Append_Field (L, Sel, F, Loc);
         exception
            when Constraint_Error =>
               Fail (L, Load_Bad_Integer, Loc);
         end;
         return;
      end if;
      if CT /= E.Mod_None then
         --  Comparisons need a bare integer. Quoted text stays text
         --  in this loader, so a quoted number is malformed here;
         --  non-numeric and out-of-range magnitudes are malformed
         --  too (pySigma types compare operators as numeric-only).
         if not Is_Plain then
            Fail (L, Load_Bad_Integer, Loc);
            return;
         end if;
         begin
            F := (Field => Field, Modifiers => Mods,
                  Expected => (Kind => E.E_Int,
                               Int_Value => Integer'Value (Text)),
                  Views => (others => <>));
            Append_Field (L, Sel, F, Loc);
         exception
            when Constraint_Error =>
               Fail (L, Load_Bad_Integer, Loc);
         end;
         return;
      end if;
      if Has_CIDR then
         declare
            Net : constant IP.IP_Network := IP.Parse_Network (Text);
         begin
            if Net.Base.Length = 0 then
               Fail (L, Load_Bad_Value, Loc);
               return;
            end if;
            F := (Field => Field, Modifiers => Mods,
                  Expected => (Kind => E.E_CIDR, Net => Net),
                  Views => (others => <>));
            Append_Field (L, Sel, F, Loc);
         end;
         return;
      end if;
      F := (Field => Field, Modifiers => Mods,
            Expected => (Kind => E.E_Text,
                         Single => (Length => 0, Data => [others => ' '])),
                Views => (others => <>));
      if Wants_Pattern then
         declare
            Is_Re                    : constant Boolean :=
              E.Has_Re_Modifier (Mods);
            P                        : E.Pattern_Result;
            Prog                     : E.NFA_Program;
            Kind                     : Pat_Fail_Kind;
            Where                    : Natural;
            Fold, ML, Dot            : Boolean;
            Anch_S, Anch_E           : Boolean;
         begin
            if Is_Re and then Is_Plain
              and then Is_Integer_Text (Text)
            then
               --  `re` is a string modifier (spec appendix); a YAML
               --  integer under it is a type error, like a view over
               --  an integer (Load_Bad_Value).
               Fail (L, Load_Bad_Value, Loc);
               return;
            end if;
            P := E.To_Pattern (Text);
            if not P.Ok then
               Fail (L, Load_Too_Long, Loc);
               return;
            end if;
            Pattern_Flags
              (Mods, Is_Re, Fold, ML, Dot, Anch_S, Anch_E);
            Compile_Pattern_Value
              (Text, Is_Re, Fold, ML, Dot, Anch_S, Anch_E,
               Prog, Kind, Where);
            if Kind /= Pat_Ok then
               Map_Pattern_Fail (L, Kind, Loc);
               return;
            end if;
            F.Expected :=
              (Kind => E.E_Pattern, Pattern => P.Value, Prog => Prog);
         end;
      elsif Is_Plain then
         if VT /= E.Mod_None then
            --  Views derive from text; a view over an integer
            --  value is a malformed rule.
            Fail (L, Load_Bad_Value, Loc);
            return;
         end if;
         begin
            F.Expected :=
              (Kind => E.E_Int,
               Int_Value => Integer'Value (Text));
         exception
            when Constraint_Error =>
               declare
                  V : constant E.Value_Result :=
                    E.To_Value_Text (Unescape_Value (Text));
               begin
                  if not V.Ok then
                     Fail (L, Load_Too_Long, Loc);
                     return;
                  end if;
                  F.Expected := (Kind => E.E_Text, Single => V.Value);
               end;
         end;
      else
         declare
            V : constant E.Value_Result :=
              E.To_Value_Text (Unescape_Value (Text));
         begin
            if not V.Ok then
               Fail (L, Load_Too_Long, Loc);
               return;
            end if;
            F.Expected := (Kind => E.E_Text, Single => V.Value);
         end;
      end if;
      if VT /= E.Mod_None and then F.Expected.Kind = E.E_Text then
         --  Only text values get derived views; patterns carry
         --  their program in Expected and views never ride with
         --  them (the chain gate refuses the mix at match time).
         if VT = E.Mod_Base64Offset then
            Derive_Offset (L, Unescape_Value (Text), Loc,
                             F.Views.Offset, Fatal);
            if Fatal then
               return;
            end if;
            F.Views.Has_Offset := True;
            F.Views.Count := 1;
         else
            Derive_Single (L, VT, Unescape_Value (Text), Loc, VW, Fatal);
            if Fatal then
               return;
            end if;
            F.Views.Items (1) := VW;
            F.Views.Count := 1;
         end if;
      end if;
      Append_Field (L, Sel, F, Loc);
   end Add_Scalar_Field;

   procedure Add_List_Item
     (L   : in out Loader;
      Idx : Natural;
      Text : String; Is_Plain : Boolean; Loc : Natural)
   is
      --  Idx is the selection frame owning the list: list scalars
      --  arrive while the sequence's skip frame is on top, so the
      --  top frame is NOT the accumulator (wrong-frame items used to
      --  vanish into the skip frame, loading every YAML list empty).
      F : Frame renames L.Frames (Idx);
   begin
      if F.List_Count >= Limits.Default_Values_Per_Sel then
         Fail (L, Load_Too_Many_Values, Loc);
         return;
      end if;
      if Is_Plain then
         declare
            V : Integer;
         begin
            --  Convert first: incrementing before converting used to
            --  leak phantom empty items on Constraint_Error.
            V := Integer'Value (Text);
            F.List_Count := F.List_Count + 1;
            F.List_Ints (F.List_Count) := V;
            F.List_Has_Int := True;
            return;
         exception
            when Constraint_Error =>
               null;
         end;
      end if;
      declare
         V : constant E.Value_Result := E.To_Value_Text (Text);
      begin
         if not V.Ok then
            Fail (L, Load_Too_Long, Loc);
            return;
         end if;
         F.List_Count := F.List_Count + 1;
         F.List_Items (F.List_Count) := V.Value;
         F.List_Has_Txt := True;
      end;
   end Add_List_Item;

   function List_Has_Wildcard (F : Frame) return Boolean is
      --  True iff any text item carries an unescaped Sigma
      --  wildcard (implicit-wildcard routing for lists).
   begin
      for I in 1 .. F.List_Count loop
         if Has_Wildcard
           (F.List_Items (I).Data (1 .. F.List_Items (I).Length))
         then
            return True;
         end if;
      end loop;
      return False;
   end List_Has_Wildcard;

   procedure Close_List
     (L : in out Loader; Idx : Natural; Loc : Natural) is
      F     : Frame renames L.Frames (Idx);
      Field : E.Field_Name;
      Mods  : E.Modifier_Set;
      OK    : Boolean;
      FC    : E.Field_Constraint;
      VT    : E.Modifier_Kind;
      CT    : E.Modifier_Kind;
      Time_Op : E.Modifier_Kind;
      Has_CIDR : Boolean;
      Has_Ref  : Boolean;
      Has_Exp  : Boolean;
      VW    : E.Single_View;
      Fatal : Boolean;
   begin
      F.In_List := False;
      Parse_Field_Key
        (L, F.Key (1 .. F.Key_Len), Loc, Field, Mods, OK);
      if not OK then
         return;
      end if;
      if not E.Chain_Supported (Mods) then
         Fail (L, Load_Unsupported_Chain, Loc);
         return;
      end if;
      if E.Has_Modifier (Mods, E.Mod_Exists) then
         --  Presence never takes a list value.
         Fail (L, Load_Bad_Value, Loc);
         return;
      end if;
      VT := E.View_Token (Mods);
      CT := E.Comparison_Of (Mods);
      Has_CIDR := E.Has_Modifier (Mods, E.Mod_CIDR);
      Has_Ref := E.Has_Modifier (Mods, E.Mod_Fieldref);
      Has_Exp := E.Has_Modifier (Mods, E.Mod_Expand);
      Time_Op := E.Time_Of (Mods);
      if Time_Op /= E.Mod_None then
         --  Timestamp parts compare one scalar component, never a list.
         Fail (L, Load_Bad_Value, Loc);
         return;
      end if;
      if CT /= E.Mod_None and then Has_CIDR then
         Fail (L, Load_Unsupported_Chain, Loc);
         return;
      end if;
      if F.List_Has_Int and then F.List_Has_Txt then
         --  Mixed lists never compare and never form networks.
         if Has_CIDR then
            Fail (L, Load_Bad_Value, Loc);
         else
            Fail (L, Load_Bad_Integer, Loc);
         end if;
         return;
      end if;
      if CT /= E.Mod_None and then F.List_Has_Txt then
         --  Comparison values are bare integers, never text.
         Fail (L, Load_Bad_Integer, Loc);
         return;
      end if;
      if Has_CIDR and then F.List_Has_Int then
         --  Networks parse from text; integers are malformed here.
         Fail (L, Load_Bad_Value, Loc);
         return;
      end if;
      if VT /= E.Mod_None and then F.List_Has_Int then
         --  Views derive from text; a view over integers is malformed.
         Fail (L, Load_Bad_Value, Loc);
         return;
      end if;
      if Has_Ref or else Has_Exp then
         --  `fieldref` names one target field, never a list (SPEC
         --  P3b); `expand` lists carry one template per item. Both
         --  refuse patterns, views, comparisons, and networks here
         --  (the core gate agrees); integers are not templates, so
         --  an integer list under `expand` is refused rather than
         --  compared numerically behind the author's back.
         if Has_Ref or else E.Has_Re_Modifier (Mods)
           or else VT /= E.Mod_None or else CT /= E.Mod_None
           or else Has_CIDR
           or else (Has_Exp and then F.List_Has_Int)
         then
            Fail (L, Load_Unsupported_Chain, Loc);
            return;
         end if;
         for I in 1 .. F.List_Count loop
            if not Template_Shape_Ok
              (F.List_Items (I).Data (1 .. F.List_Items (I).Length))
            then
               Fail (L, Load_Bad_Value, Loc);
               return;
            end if;
         end loop;
         FC := (Field => Field, Modifiers => Mods,
                Expected => (Kind => E.E_Text_List,
                             Items => [others =>
                               (Length => 0, Data => [others => ' '])],
                             Count => 0),
                Views => (others => <>));
         FC.Expected.Count := F.List_Count;
         for I in 1 .. F.List_Count loop
            declare
               Raw : constant String :=
                 F.List_Items (I).Data (1 .. F.List_Items (I).Length);
               V   : constant E.Value_Result := E.To_Value_Text (Raw);
            begin
               if not V.Ok then
                  Fail (L, Load_Too_Long, Loc);
                  return;
               end if;
               FC.Expected.Items (I) := V.Value;
            end;
         end loop;
         Append_Field (L, F.Sel_Index, FC, Loc);
         F.List_Count := 0;
         F.List_Has_Int := False;
         F.List_Has_Txt := False;
         return;
      end if;
      if E.Has_Re_Modifier (Mods) or else List_Has_Wildcard (F) then
         --  Pattern list: every text item compiles to its own
         --  program (non-wildcard items compile as literals, so a
         --  mixed glob/plain list stays uniformly E_Pattern_List).
         if F.List_Has_Int then
            --  `re`/patterns over integers are a type error
            --  (string semantics); mixed int/text pattern lists
            --  are refused like every other mixed list.
            Fail (L, Load_Bad_Value, Loc);
            return;
         end if;
         declare
            Is_Re         : constant Boolean :=
              E.Has_Re_Modifier (Mods);
            Fold, ML, Dot : Boolean;
            Anch_S, Anch_E : Boolean;
            Kind          : Pat_Fail_Kind;
            Where         : Natural;
         begin
            Pattern_Flags (Mods, Is_Re, Fold, ML, Dot, Anch_S, Anch_E);
            FC := (Field => Field, Modifiers => Mods,
                   Expected => (Kind      => E.E_Pattern_List,
                                Pat_Items => [others => (Length => 0,
                                                        Data => [others => ' '])],
                                Pat_Progs => [others => (others => <>)],
                                Pat_Count => 0),
                   Views => (others => <>));
            FC.Expected.Pat_Count := F.List_Count;
            for I in 1 .. F.List_Count loop
               declare
                  Item : constant String :=
                    F.List_Items (I).Data (1 .. F.List_Items (I).Length);
                  P    : E.Pattern_Result;
               begin
                  P := E.To_Pattern (Item);
                  if not P.Ok then
                     Fail (L, Load_Too_Long, Loc);
                     return;
                  end if;
                  FC.Expected.Pat_Items (I) := P.Value;
                  Compile_Pattern_Value
                    (Item, Is_Re, Fold, ML, Dot, Anch_S, Anch_E,
                     FC.Expected.Pat_Progs (I), Kind, Where);
                  if Kind /= Pat_Ok then
                     Map_Pattern_Fail (L, Kind, Loc);
                     return;
                  end if;
               end;
            end loop;
         end;
      elsif F.List_Has_Int then
         FC := (Field => Field, Modifiers => Mods,
                Expected => (Kind => E.E_Int_List,
                             Ints => [others => 0],
                             Int_Count => 0),
                  Views => (others => <>));
         FC.Expected.Int_Count := F.List_Count;
         for I in 1 .. F.List_Count loop
            FC.Expected.Ints (I) := F.List_Ints (I);
         end loop;
      elsif Has_CIDR then
         FC := (Field => Field, Modifiers => Mods,
                Expected => (Kind => E.E_CIDR_List,
                             Nets => [others => <>],
                             Net_Count => 0),
                Views => (others => <>));
         FC.Expected.Net_Count := F.List_Count;
         for I in 1 .. F.List_Count loop
            declare
               Net : constant IP.IP_Network := IP.Parse_Network
                 (F.List_Items (I).Data (1 .. F.List_Items (I).Length));
            begin
               if Net.Base.Length = 0 then
                  Fail (L, Load_Bad_Value, Loc);
                  return;
               end if;
               FC.Expected.Nets (I) := Net;
            end;
         end loop;
      else
         FC := (Field => Field, Modifiers => Mods,
                Expected => (Kind => E.E_Text_List,
                             Items => [others =>
                               (Length => 0, Data => [others => ' '])],
                             Count => 0),
                Views => (others => <>));
          FC.Expected.Count := F.List_Count;
          for I in 1 .. F.List_Count loop
             declare
                Raw : constant String :=
                  F.List_Items (I).Data (1 .. F.List_Items (I).Length);
             begin
                FC.Expected.Items (I) :=
                  E.To_Value_Text (Unescape_Value (Raw)).Value;
             end;
          end loop;
         if VT /= E.Mod_None then
            if VT = E.Mod_Base64Offset then
               --  One value fans into three alternatives; a list of
               --  those needs per-value grouping the flat rule
               --  cannot express, so the chain is refused here.
               Fail (L, Load_Unsupported_Chain, Loc);
               return;
            end if;
            for I in 1 .. F.List_Count loop
               declare
                  Raw : constant String :=
                    F.List_Items (I).Data (1 .. F.List_Items (I).Length);
               begin
                  Derive_Single
                    (L, VT, Unescape_Value (Raw), Loc, VW, Fatal);
                  if Fatal then
                     return;
                  end if;
                  FC.Views.Items (I) := VW;
               end;
            end loop;
            FC.Views.Count := F.List_Count;
         end if;
      end if;
      Append_Field (L, F.Sel_Index, FC, Loc);
      F.List_Count := 0;
      F.List_Has_Int := False;
      F.List_Has_Txt := False;
   end Close_List;

   procedure Open_Selection (L : in out Loader; Name : String; Loc : Natural) is
   begin
      if not E.Can_Add_Selection (L.Rule.Sel_Count) then
         Fail (L, Load_Too_Many_Selections, Loc);
         Push (L, F_Skip, Loc);
         return;
      end if;
      declare
         R : constant E.Field_Result := E.To_Field_Name (Name);
      begin
         if not R.Ok then
            Fail (L, Load_Too_Long, Loc);
            Push (L, F_Skip, Loc);
            return;
         end if;
         if R.Value.Length = 0 then
            Fail (L, Load_Bad_Metadata, Loc);
            Push (L, F_Skip, Loc);
            return;
         end if;
         for I in 1 .. L.Rule.Sel_Count loop
            if E.Image_Of (L.Rule.Selections (I).Name) = Name then
               Fail (L, Load_Duplicate_Selection, Loc);
               Push (L, F_Skip, Loc);
               return;
            end if;
         end loop;
         L.Rule.Sel_Count := L.Rule.Sel_Count + 1;
         L.Rule.Selections (L.Rule.Sel_Count).Name := R.Value;
         L.Rule.Selections (L.Rule.Sel_Count).Field_Count := 0;
         for J in L.Rule.Selections (L.Rule.Sel_Count).Fields'Range loop
            L.Rule.Selections (L.Rule.Sel_Count).Fields (J) :=
               (Field     => (Length => 0, Data => [others => ' ']),
                Modifiers => E.Empty_Modifiers,
                Expected  => (Kind   => E.E_Text,
                              Single => (Length => 0,
                                         Data => [others => ' '])),
            Views => (others => <>));
         end loop;
         Push (L, F_Selection, Loc);
         L.Frames (L.Depth).Sel_Index := L.Rule.Sel_Count;
      end;
   end Open_Selection;

   ------------------------
   --  Condition parsing --
   ------------------------

   type Token_Array is array (1 .. Max_Cond_Tokens) of Token_Buffer;
   type Token_Lens is array (1 .. Max_Cond_Tokens) of Natural;

   function Resolve_Ref
     (L : in out Loader; Name : String; Loc : Natural) return Natural
   is
   begin
      for I in 1 .. L.Rule.Sel_Count loop
         if E.Image_Of (L.Rule.Selections (I).Name) = Name then
            return I;
         end if;
      end loop;
      Fail (L, Load_Unresolved_Condition,
            (if Loc = 0 then L.Cond_Loc else Loc));
      return 0;
   end Resolve_Ref;

   function New_Node (L : in out Loader; N : E.Condition_Node) return Natural is
   begin
      if not E.Can_Add_Node (L.Rule.Node_Count) then
         Fail (L, Load_Too_Many_Nodes, 0);
         return 0;
      end if;
      L.Rule.Node_Count := L.Rule.Node_Count + 1;
      L.Rule.Nodes (L.Rule.Node_Count) := N;
      return L.Rule.Node_Count;
   end New_Node;

   --  Condition grammar (see SPECIFICATION.md):
   --    or  := and {"or" and}
   --    and := unary {"and" unary}
   --    unary := ["not"] primary
   --    primary := IDENT | "(" or ")"
   --             | ("1" | "all") "of" (PREFIX* | "them" | "*")
   --  PREFIX* selects by name prefix; "them"/"*" select every
   --  selection (represented as an empty prefix, which Has_Prefix
   --  treats as a match-all). Legacy Sigma v1 `| count()` / `near`
   --  aggregation is not in the 2.x grammar and is rejected.
   procedure Parse_Condition (L : in out Loader) is
      Tokens : Token_Array := [others => [others => ' ']];
      Lens   : Token_Lens := [others => 0];
      Count  : Natural := 0;
      Pos    : Natural := 1;
      Start  : Natural;

      function Tok (I : Natural) return String is
        (Tokens (I) (1 .. Lens (I)));

      function Is_Sep (C : Character) return Boolean is
        (C = ' ' or else C = '(' or else C = ')' or else C = '|'
         or else C = ',' or else C = '>' or else C = '<'
         or else C = '=');

      procedure Parse_Or (R : out Natural; Ok : out Boolean);
      procedure Parse_And (R : out Natural; Ok : out Boolean);
      procedure Parse_Unary (R : out Natural; Ok : out Boolean);
      procedure Parse_Primary (R : out Natural; Ok : out Boolean);

      procedure Parse_Primary (R : out Natural; Ok : out Boolean) is
         Idx : Natural;
      begin
         R := 0;
         Ok := False;
         if Pos > Count then
            Fail (L, Load_Unknown_Condition, 0);
            return;
         end if;
         if Tok (Pos) = "(" then
            Pos := Pos + 1;
            Parse_Or (R, Ok);
            if not Ok then
               return;
            end if;
            if Pos > Count or else Tok (Pos) /= ")" then
               Fail (L, Load_Unknown_Condition, 0);
               R := 0;
               Ok := False;
               return;
            end if;
            Pos := Pos + 1;
            Ok := True;
         elsif Tok (Pos) = "1" or else Tok (Pos) = "all" then
            declare
               Is_One : constant Boolean := Tok (Pos) = "1";
            begin
               Pos := Pos + 1;
               if Pos + 1 > Count + 1
                 or else Tok (Pos) /= "of"
               then
                  Fail (L, Load_Unknown_Condition, 0);
                  return;
               end if;
               Pos := Pos + 1;
               if Pos > Count then
                  Fail (L, Load_Unknown_Condition, 0);
                  return;
               end if;
               declare
                  P      : constant String := Tok (Pos);
                  Prefix : E.Field_Name := E.To_Field_Name ("").Value;
                  Named_Prefix : Boolean := False;
               begin
                  if P = "them" or else P = "*" then
                     Pos := Pos + 1;
                  else
                     if P'Length < 2 or else P (P'Last) /= '*' then
                        Fail (L, Load_Unknown_Condition, 0);
                        return;
                     end if;
                     declare
                        FR : constant E.Field_Result :=
                          E.To_Field_Name (P (P'First .. P'Last - 1));
                     begin
                        if not FR.Ok then
                           Fail (L, Load_Too_Long, 0);
                           return;
                        end if;
                        Prefix := FR.Value;
                     end;
                     Named_Prefix := True;
                     Pos := Pos + 1;
                  end if;
                  if Named_Prefix then
                     declare
                        Found : Natural := 0;
                     begin
                        for I in 1 .. L.Rule.Sel_Count loop
                           if E.Has_Prefix
                             (L.Rule.Selections (I).Name, Prefix)
                           then
                              Found := Found + 1;
                           end if;
                        end loop;
                        if Found = 0 then
                           Fail (L, Load_Unresolved_Condition,
                                 L.Cond_Loc);
                           return;
                        end if;
                     end;
                  end if;
                  if Is_One then
                     Idx := New_Node
                       (L, (Kind => E.N_One_Of, Prefix => Prefix));
                  else
                     Idx := New_Node
                       (L, (Kind => E.N_All_Of, Prefix => Prefix));
                  end if;
                  if L.Error /= Load_Ok then
                     return;
                  end if;
                  R := Idx;
                  Ok := True;
               end;
            end;
         elsif Tok (Pos) = "near" or else Tok (Pos) = "count" then
            --  Sigma v1 legacy aggregation, removed in 2.x.
            Fail (L, Load_Unknown_Condition, 0);
            return;
         else
            declare
               S : constant Natural := Resolve_Ref (L, Tok (Pos), 0);
            begin
               if L.Error /= Load_Ok then
                  return;
               end if;
               Pos := Pos + 1;
               Idx := New_Node (L, (Kind => E.N_Ref, Sel_Index => S));
               if L.Error /= Load_Ok then
                  return;
               end if;
               R := Idx;
               Ok := True;
            end;
         end if;
      end Parse_Primary;

      procedure Parse_Unary (R : out Natural; Ok : out Boolean) is
         Inner : Natural;
         Idx   : Natural;
      begin
         if Pos <= Count and then Tok (Pos) = "not" then
            Pos := Pos + 1;
            Parse_Primary (Inner, Ok);
            if not Ok then
               R := 0;
               return;
            end if;
            Idx := New_Node (L, (Kind => E.N_Not, Child => Inner));
            if L.Error /= Load_Ok then
               Ok := False;
               R := 0;
               return;
            end if;
            R := Idx;
            Ok := True;
         else
            Parse_Primary (R, Ok);
         end if;
      end Parse_Unary;

      procedure Parse_And (R : out Natural; Ok : out Boolean) is
         Left, Right : Natural;
         Idx         : Natural;
      begin
         Parse_Unary (Left, Ok);
         if not Ok then
            R := 0;
            return;
         end if;
         while Pos <= Count and then Tok (Pos) = "and" loop
            Pos := Pos + 1;
            Parse_Unary (Right, Ok);
            if not Ok then
               R := 0;
               return;
            end if;
            Idx := New_Node
              (L, (Kind => E.N_And, Left => Left, Right => Right));
            if L.Error /= Load_Ok then
               Ok := False;
               R := 0;
               return;
            end if;
            Left := Idx;
         end loop;
         R := Left;
         Ok := True;
      end Parse_And;

      procedure Parse_Or (R : out Natural; Ok : out Boolean) is
         Left, Right : Natural;
         Idx         : Natural;
      begin
         Parse_And (Left, Ok);
         if not Ok then
            R := 0;
            return;
         end if;
         while Pos <= Count and then Tok (Pos) = "or" loop
            Pos := Pos + 1;
            Parse_And (Right, Ok);
            if not Ok then
               R := 0;
               return;
            end if;
            Idx := New_Node
              (L, (Kind => E.N_Or, Left => Left, Right => Right));
            if L.Error /= Load_Ok then
               Ok := False;
               R := 0;
               return;
            end if;
            Left := Idx;
         end loop;
         R := Left;
         Ok := True;
      end Parse_Or;

      Root : Natural;
      Ok   : Boolean;
   begin
      --  Tokenize on spaces, with parentheses as standalone tokens so
      --  `(selection)` and `a)and` parse without required padding.
      --  Aggregation punctuation (`|`, comparisons, comma) is also
      --  standalone; two-character `>=`, `<=`, `==` stay together.
      while Pos <= L.Cond_Len loop
         while Pos <= L.Cond_Len and then L.Cond (Pos) = ' ' loop
            Pos := Pos + 1;
         end loop;
         exit when Pos > L.Cond_Len;
         if L.Cond (Pos) = '(' or else L.Cond (Pos) = ')'
           or else L.Cond (Pos) = '|' or else L.Cond (Pos) = ','
         then
            if Count >= Max_Cond_Tokens then
               Fail (L, Load_Too_Many_Nodes, 0);
               return;
            end if;
            Count := Count + 1;
            Lens (Count) := 1;
            Tokens (Count) (1) := L.Cond (Pos);
            Pos := Pos + 1;
         elsif L.Cond (Pos) = '>' or else L.Cond (Pos) = '<'
           or else L.Cond (Pos) = '='
         then
            if Count >= Max_Cond_Tokens then
               Fail (L, Load_Too_Many_Nodes, 0);
               return;
            end if;
            Count := Count + 1;
            Tokens (Count) (1) := L.Cond (Pos);
            if Pos < L.Cond_Len and then L.Cond (Pos + 1) = '=' then
               Lens (Count) := 2;
               Tokens (Count) (2) := '=';
               Pos := Pos + 2;
            else
               Lens (Count) := 1;
               Pos := Pos + 1;
            end if;
         else
            Start := Pos;
            while Pos <= L.Cond_Len
              and then not Is_Sep (L.Cond (Pos))
            loop
               Pos := Pos + 1;
            end loop;
            if Count >= Max_Cond_Tokens then
               Fail (L, Load_Too_Many_Nodes, 0);
               return;
            end if;
            if Pos - Start > Max_Token_Length then
               Fail (L, Load_Too_Long, 0);
               return;
            end if;
            Count := Count + 1;
            Lens (Count) := Pos - Start;
            Tokens (Count) (1 .. Pos - Start) := L.Cond (Start .. Pos - 1);
         end if;
      end loop;
      if Count = 0 then
         Fail (L, Load_Empty_Rule, 0);
         return;
      end if;
      Pos := 1;
      Parse_Or (Root, Ok);
      if not Ok then
         return;
      end if;
      if Pos <= Count then
         Fail (L, Load_Unknown_Condition, 0);
         return;
      end if;
      L.Rule.Root := Root;
   end Parse_Condition;

   --------------------
   --  Event driver --
   --------------------

   procedure Handle_Scalar
     (L : in out Loader; Text : String; Is_Plain : Boolean; Loc : Natural)
   is
      F : Frame renames L.Frames (L.Depth);
   begin
      if F.Ignored then
         return;
      end if;
      if F.In_List then
         Add_List_Item (L, L.Depth, Text, Is_Plain, Loc);
         return;
      end if;
      if F.Expects_Key then
         Copy_Key (L, Text, Loc);
         return;
      end if;
      F.Expects_Key := True;
      case F.Kind is
         when F_Root =>
            declare
               Key : constant String := Pending_Key (L);
            begin
               if Key = "title" then
                  if L.Seen_Title then
                     Fail (L, Load_Bad_Metadata, Loc);
                     return;
                  end if;
                  if Text'Length > Max_Metadata_Length then
                     Fail (L, Load_Too_Long, Loc);
                     return;
                  end if;
                  if not Is_Metadata_Text (Text) then
                     Fail (L, Load_Bad_Metadata, Loc);
                     return;
                  end if;
                  L.Seen_Title := True;
               elsif Key = "id" then
                  if L.Seen_Id then
                     Fail (L, Load_Bad_Metadata, Loc);
                     return;
                  end if;
                  if not Is_UUID (Text) then
                     Fail (L, Load_Bad_Metadata, Loc);
                     return;
                  end if;
                  L.Seen_Id := True;
               elsif Key = "status" then
                  if L.Seen_Status then
                     Fail (L, Load_Bad_Metadata, Loc);
                     return;
                  end if;
                  if not Is_Status_Value (Text) then
                     Fail (L, Load_Bad_Metadata, Loc);
                     return;
                  end if;
                  L.Seen_Status := True;
               elsif Key = "license" then
                  if L.Seen_License then
                     Fail (L, Load_Bad_Metadata, Loc);
                     return;
                  end if;
                  if Text'Length > Max_Metadata_Length then
                     Fail (L, Load_Too_Long, Loc);
                     return;
                  end if;
                  if not Is_Metadata_Text (Text) then
                     Fail (L, Load_Bad_Metadata, Loc);
                     return;
                  end if;
                  L.Seen_License := True;
               elsif Key = "logsource" or else Key = "detection"
                 or else Key = "condition"
               then
                  --  These are mapping/scalar slots with fixed shapes;
                  --  a scalar here is a schema error, not metadata.
                  Fail (L, Load_Bad_Metadata, Loc);
                  return;
               end if;
               --  Other root scalars (author, level, date, ...) are
               --  accepted metadata and intentionally ignored.
            end;
         when F_Logsource =>
            declare
               Key : constant String := Pending_Key (L);
            begin
               if not Is_Logsource_Key (Key) then
                  Fail (L, Load_Bad_Metadata, Loc);
                  return;
               end if;
               if Text'Length > Max_Metadata_Length then
                  Fail (L, Load_Too_Long, Loc);
                  return;
               end if;
               if not Is_Metadata_Text (Text) then
                  Fail (L, Load_Bad_Metadata, Loc);
                  return;
               end if;
               L.Log_Entries := L.Log_Entries + 1;
               if Is_Logsource_Classifier (Key) then
                  L.Log_Classifier := True;
               end if;
            end;
         when F_Detection =>
            --  `condition` lives under `detection` in real Sigma rules.
            if Pending_Key (L) = "condition" then
               if L.Seen_Condition then
                  Fail (L, Load_Bad_Metadata, Loc);
                  return;
               end if;
               if Text'Length > Max_Cond_Length then
                  Fail (L, Load_Too_Long, Loc);
                  return;
               end if;
               L.Cond_Len := Text'Length;
               L.Cond (1 .. Text'Length) := Text;
               L.Cond_Loc := Loc;
               L.Have_Cond := True;
               L.Seen_Condition := True;
            else
               --  Detection entries are mappings (selections) or the
               --  scalar condition; a bare scalar is malformed.
               Fail (L, Load_Bad_Metadata, Loc);
               return;
            end if;
         when F_Selection =>
            Add_Scalar_Field
              (L, F.Sel_Index, Pending_Key (L), Text, Is_Plain, Loc);
         when F_Skip =>
            null;
      end case;
   end Handle_Scalar;

   procedure Handle_Map_Value (L : in out Loader; Loc : Natural) is
      F   : Frame renames L.Frames (L.Depth);
      Key : constant String := Pending_Key (L);
   begin
      if F.Ignored then
         Push (L, F_Skip, Loc);
         return;
      end if;
      if F.Expects_Key then
         --  No pending key: this mapping is the frame's own content
         --  (document root, or the body of detection/selection).
         return;
      end if;
      F.Expects_Key := True;
      case F.Kind is
         when F_Root =>
            if Key = "title" or else Key = "id"
              or else Key = "status" or else Key = "license"
              or else Key = "condition"
            then
               Fail (L, Load_Bad_Metadata, Loc);
               return;
            elsif Key = "logsource" then
               if L.Seen_Logsource then
                  Fail (L, Load_Bad_Metadata, Loc);
                  return;
               end if;
               L.Seen_Logsource := True;
               Push (L, F_Logsource, Loc);
            elsif Key = "detection" then
               if L.Seen_Detection then
                  Fail (L, Load_Bad_Metadata, Loc);
                  return;
               end if;
               L.Seen_Detection := True;
               Push (L, F_Detection, Loc);
               L.In_Detect := True;
            else
               --  Other metadata subtrees (references, tags, ...).
               Push (L, F_Skip, Loc);
            end if;
         when F_Logsource =>
            --  logsource values are scalars; collections are malformed.
            Fail (L, Load_Bad_Metadata, Loc);
         when F_Detection =>
            if Key = "condition" then
               Fail (L, Load_Bad_Metadata, Loc);
            else
               Open_Selection (L, Key, Loc);
            end if;
         when F_Selection =>
            --  A mapping as a field value is outside Phase 1.
            Fail (L, Load_Unknown_Condition, Loc);
            Push (L, F_Skip, Loc);
         when F_Skip =>
            Push (L, F_Skip, Loc);
      end case;
   end Handle_Map_Value;

   procedure Handle_Seq_Value (L : in out Loader; Loc : Natural) is
      F : Frame renames L.Frames (L.Depth);
   begin
      if F.Ignored then
         Push (L, F_Skip, Loc);
         return;
      end if;
      if F.Kind = F_Skip then
         --  A sequence nested inside a list value is outside Phase 1.
         Fail (L, Load_Unknown_Condition, Loc);
         Push (L, F_Skip, Loc);
         return;
      end if;
      if F.Expects_Key then
         --  No pending key: a bare sequence where a mapping belongs.
         Fail (L, Load_Unknown_Condition, Loc);
         Push (L, F_Skip, Loc);
         return;
      end if;
      F.Expects_Key := True;
      case F.Kind is
         when F_Selection =>
            F.In_List := True;
            F.List_Count := 0;
            F.List_Has_Int := False;
            F.List_Has_Txt := False;
            --  Items arrive while the sequence's skip frame is on top;
            --  the scalar/sequence-end handlers redirect them to the
            --  selection frame below.
            Push (L, F_Skip, Loc);
         when F_Root =>
            if Pending_Key (L) = "title" or else Pending_Key (L) = "id"
              or else Pending_Key (L) = "status"
              or else Pending_Key (L) = "license"
              or else Pending_Key (L) = "logsource"
              or else Pending_Key (L) = "detection"
              or else Pending_Key (L) = "condition"
            then
               Fail (L, Load_Bad_Metadata, Loc);
               return;
            end if;
            --  List-valued metadata (tags, references, ...).
            Push (L, F_Skip, Loc);
         when F_Logsource | F_Detection =>
            Fail (L, Load_Bad_Metadata, Loc);
         when F_Skip =>
            Fail (L, Load_Unknown_Condition, Loc);
            Push (L, F_Skip, Loc);
      end case;
   end Handle_Seq_Value;

   procedure Load_Detection
     (YAML_Text : String;
      Rule      : out E.Compiled_Rule;
      Error     : out Load_Error;
      Detail    : out Natural)
   is
      P  : Instance;
      L  : Loader;
      Ev : Yaml.Event;
   begin
      Clear_Rule (Rule);
      P.Set_Input (YAML_Text);
      Push (L, F_Root, 0);
      loop
         begin
            Ev := P.Next;
         exception
            when Yaml.Lexer_Error | Yaml.Parser_Error =>
               Fail (L, Load_YAML_Error,
                     Natural (P.Current_Lexer_Token_Start.Index));
               exit;
         end;
         case Ev.Kind is
            when Yaml.Stream_End =>
               exit;
            when Yaml.Stream_Start | Yaml.Document_Start
               | Yaml.Document_End | Yaml.Annotation_Start
               | Yaml.Annotation_End =>
               null;
            when Yaml.Alias =>
               --  Anchors/aliases are valid YAML but outside Phase 1.
               Fail (L, Load_YAML_Error,
                     Natural (Ev.Start_Position.Index));
               exit;
            when Yaml.Scalar =>
               declare
                  S : constant String := Ev.Content.Value.Data.all;
                  Plain : constant Boolean :=
                    Ev.Scalar_Style = Yaml.Plain;
               begin
                  --  Route list items to the selection frame below the
                  --  sequence's skip frame.
                  if L.Depth >= 2
                    and then L.Frames (L.Depth).Kind = F_Skip
                    and then L.Frames (L.Depth - 1).In_List
                  then
                     Add_List_Item (L, L.Depth - 1, S, Plain,
                       Natural (Ev.Start_Position.Index));
                  else
                     Handle_Scalar
                       (L, S, Plain,
                        Natural (Ev.Start_Position.Index));
                  end if;
               end;
               exit when L.Error /= Load_Ok;
            when Yaml.Mapping_Start =>
               Handle_Map_Value (L, Natural (Ev.Start_Position.Index));
               exit when L.Error /= Load_Ok;
            when Yaml.Mapping_End =>
               Pop (L);
            when Yaml.Sequence_Start =>
               Handle_Seq_Value (L, Natural (Ev.Start_Position.Index));
               exit when L.Error /= Load_Ok;
            when Yaml.Sequence_End =>
               --  Close the list on the selection frame below the
               --  sequence's skip frame.
               if L.Depth >= 2
                 and then L.Frames (L.Depth).Kind = F_Skip
                 and then L.Frames (L.Depth - 1).In_List
               then
                  L.Frames (L.Depth - 1).In_List := False;
                  Close_List
                    (L, L.Depth - 1,
                     Natural (Ev.Start_Position.Index));
               end if;
               Pop (L);
               exit when L.Error /= Load_Ok;
         end case;
      end loop;
      if L.Error = Load_Ok then
         if not L.Seen_Title then
            Fail (L, Load_Missing_Field, 0);
         elsif not L.Seen_Logsource then
            Fail (L, Load_Missing_Field, 0);
         elsif not L.Seen_Detection then
            Fail (L, Load_Missing_Field, 0);
         elsif L.Log_Entries = 0 or else not L.Log_Classifier then
            Fail (L, Load_Bad_Metadata, 0);
         elsif L.Rule.Sel_Count = 0 then
            Fail (L, Load_Empty_Rule, 0);
         elsif not L.Have_Cond then
            Fail (L, Load_Empty_Rule, 0);
         else
            Parse_Condition (L);
         end if;
      end if;
      if L.Error = Load_Ok then
         Rule := L.Rule;
      else
         Clear_Rule (Rule);
      end if;
      Error := L.Error;
      Detail := L.Detail;
   exception
      when others =>
         Clear_Rule (Rule);
         Error := Load_Internal;
         Detail := 0;
   end Load_Detection;

   procedure Parse_Timeframe
     (Text : String; Ticks : out Natural; Ok : out Boolean)
   is
      Acc  : Natural := 0;
      D    : Natural;
      Mult : Natural;
   begin
      Ticks := 0;
      Ok := False;
      if Text'Length < 2 then
         return;
      end if;
      for I in Text'First .. Text'Last - 1 loop
         if Text (I) not in '0' .. '9' then
            return;
         end if;
         D := Character'Pos (Text (I)) - Character'Pos ('0');
         if Acc > (Natural'Last - D) / 10 then
            return;
         end if;
         Acc := Acc * 10 + D;
      end loop;
      case Text (Text'Last) is
         when 's' =>
            Mult := 1;
         when 'm' =>
            Mult := 60;
         when 'h' =>
            Mult := 3_600;
         when 'd' =>
            Mult := 86_400;
         when 'w' =>
            Mult := 604_800;
         when others =>
            return;
      end case;
      if Acc = 0 or else Acc > Natural'Last / Mult then
         return;
      end if;
      Ticks := Acc * Mult;
      Ok := True;
   end Parse_Timeframe;

   ------------------------
   --  Correlation loader --
   ------------------------

   Max_Correlation_Depth : constant := 8;

   type CFrame_Kind is
     (CF_Root, CF_Correlation, CF_Condition, CF_Rules, CF_Groups,
      CF_Fields, CF_Aliases, CF_Alias, CF_Skip);

   type CFrame is record
      Kind         : CFrame_Kind := CF_Root;
      Expects_Key  : Boolean := True;
      Key_Len      : Natural := 0;
      Key          : Key_Buffer := [others => ' '];
      Skip_Nesting : Natural := 0;
      Alias_Index  : Natural := 0;
   end record;

   type CFrame_Array is array (1 .. Max_Correlation_Depth) of CFrame;

   type CLoader is record
      Spec             : Correlation_Spec.Spec := Correlation_Spec.Empty_Spec;
      Frames           : CFrame_Array;
      Depth            : Natural := 0;
      Error            : Load_Error := Load_Ok;
      Detail           : Natural := 0;
      Seen_Correlation : Boolean := False;
      Seen_Type        : Boolean := False;
      Seen_Rules       : Boolean := False;
      Seen_Groups      : Boolean := False;
      Seen_Timespan    : Boolean := False;
      Seen_Condition   : Boolean := False;
      Seen_Field       : Boolean := False;
      Seen_Cmp         : Boolean := False;
      Seen_Percentile  : Boolean := False;
      Seen_Aliases     : Boolean := False;
   end record;

   procedure CFail
     (L : in out CLoader; E : Load_Error; Loc : Natural := 0)
   is
   begin
      if L.Error = Load_Ok then
         L.Error := E;
         L.Detail := Loc;
      end if;
   end CFail;

   procedure Push
     (L : in out CLoader; Kind : CFrame_Kind; Loc : Natural)
   is
   begin
      if L.Depth = Max_Correlation_Depth then
         CFail (L, Load_Bad_Correlation, Loc);
         return;
      end if;
      L.Depth := L.Depth + 1;
      L.Frames (L.Depth) := (Kind => Kind, others => <>);
   end Push;

   procedure Pop (L : in out CLoader; Loc : Natural) is
   begin
      if L.Depth = 0 then
         CFail (L, Load_Bad_Correlation, Loc);
      else
         L.Depth := L.Depth - 1;
      end if;
   end Pop;

   function Key_Of (F : CFrame) return String is
     (F.Key (1 .. F.Key_Len));

   procedure Set_Key
     (L : in out CLoader; Text : String; Loc : Natural)
   is
      F : CFrame renames L.Frames (L.Depth);
   begin
      if Text'Length > Max_Key_Length then
         CFail (L, Load_Too_Long, Loc);
         return;
      end if;
      F.Key_Len := Text'Length;
      F.Key (1 .. Text'Length) := Text;
      F.Expects_Key := False;
   end Set_Key;

   procedure Parse_Natural_Text
     (Text : String; Value : out Natural; Ok : out Boolean)
   is
      Acc : Natural := 0;
      D   : Natural;
   begin
      Value := 0;
      Ok := False;
      if Text'Length = 0 then
         return;
      end if;
      for I in Text'Range loop
         if Text (I) not in '0' .. '9' then
            return;
         end if;
         D := Character'Pos (Text (I)) - Character'Pos ('0');
         if Acc > (Natural'Last - D) / 10 then
            return;
         end if;
         Acc := Acc * 10 + D;
      end loop;
      Value := Acc;
      Ok := True;
   end Parse_Natural_Text;

   procedure Add_Rule (L : in out CLoader; Text : String; Loc : Natural) is
      R : constant Correlation_Spec.Text_Result :=
        Correlation_Spec.To_Text (Text);
   begin
      if not R.Ok then
         CFail (L, Load_Too_Long, Loc);
         return;
      end if;
      if L.Spec.Rule_Count = Correlation_Spec.Max_Rule_Refs then
         CFail (L, Load_Too_Many_Rules, Loc);
         return;
      end if;
      L.Spec.Rule_Count := L.Spec.Rule_Count + 1;
      L.Spec.Rules (L.Spec.Rule_Count) := R.Value;
   end Add_Rule;

   procedure Add_Group (L : in out CLoader; Text : String; Loc : Natural) is
      R : constant Correlation_Spec.Text_Result :=
        Correlation_Spec.To_Text (Text);
   begin
      if not R.Ok then
         CFail (L, Load_Too_Long, Loc);
         return;
      end if;
      if L.Spec.Groups_Count = Correlation_Spec.Max_Groups then
         CFail (L, Load_Too_Many_Fields, Loc);
         return;
      end if;
      L.Spec.Groups_Count := L.Spec.Groups_Count + 1;
      L.Spec.Groups (L.Spec.Groups_Count) := R.Value;
   end Add_Group;

   procedure Add_Field (L : in out CLoader; Text : String; Loc : Natural) is
      R : constant Correlation_Spec.Text_Result :=
        Correlation_Spec.To_Text (Text);
   begin
      if not R.Ok then
         CFail (L, Load_Too_Long, Loc);
         return;
      end if;
      if L.Spec.Field_Count = Correlation_Spec.Max_Groups then
         CFail (L, Load_Too_Many_Fields, Loc);
         return;
      end if;
      L.Spec.Field_Count := L.Spec.Field_Count + 1;
      L.Spec.Fields (L.Spec.Field_Count) := R.Value;
      if L.Spec.Field_Count = 1 then
         L.Spec.Field := R.Value;
      end if;
      L.Seen_Field := True;
   end Add_Field;

   function Find_Alias
     (L : CLoader; Name : Correlation_Spec.Text) return Natural
   is
   begin
      for I in 1 .. L.Spec.Aliases_Count loop
         if Correlation_Spec.Same (L.Spec.Aliases (I).Name, Name) then
            return I;
         end if;
      end loop;
      return 0;
   end Find_Alias;

   procedure Add_Alias
     (L : in out CLoader; Name : String; Loc : Natural) is
      R : constant Correlation_Spec.Text_Result :=
        Correlation_Spec.To_Text (Name);
   begin
      if not R.Ok then
         CFail (L, Load_Too_Long, Loc);
         return;
      end if;
      if L.Spec.Aliases_Count = Correlation_Spec.Max_Aliases then
         CFail (L, Load_Too_Many_Fields, Loc);
         return;
      end if;
      if Find_Alias (L, R.Value) /= 0 then
         CFail (L, Load_Bad_Correlation, Loc);
         return;
      end if;
      L.Spec.Aliases_Count := L.Spec.Aliases_Count + 1;
      L.Spec.Aliases (L.Spec.Aliases_Count).Name := R.Value;
   end Add_Alias;

   procedure Add_Alias_Mapping
     (L : in out CLoader; Alias_Index : Natural;
      Rule : String; Field : String; Loc : Natural)
   is
      A  : Correlation_Spec.Alias_Entry renames
        L.Spec.Aliases (Alias_Index);
      RR : constant Correlation_Spec.Text_Result :=
        Correlation_Spec.To_Text (Rule);
      FR : constant Correlation_Spec.Text_Result :=
        Correlation_Spec.To_Text (Field);
   begin
      if not RR.Ok or else not FR.Ok then
         CFail (L, Load_Too_Long, Loc);
         return;
      end if;
      if A.Mapping_Count = Correlation_Spec.Max_Rule_Refs then
         CFail (L, Load_Too_Many_Rules, Loc);
         return;
      end if;
      A.Mapping_Count := A.Mapping_Count + 1;
      A.Sources (A.Mapping_Count) := RR.Value;
      A.Fields (A.Mapping_Count) := FR.Value;
   end Add_Alias_Mapping;

   procedure Finalize_Aliases (L : in out CLoader) is
   begin
      for A in 1 .. L.Spec.Aliases_Count loop
         declare
            E : Correlation_Spec.Alias_Entry renames
              L.Spec.Aliases (A);
            Mapped : Correlation_Spec.Rule_Presence := [others => False];
            Fields : Correlation_Spec.Alias_Field_Array := [others => <>];
         begin
            for M in 1 .. E.Mapping_Count loop
               declare
                  Pos : Natural := 0;
               begin
                  for R in 1 .. L.Spec.Rule_Count loop
                     if Correlation_Spec.Same
                       (L.Spec.Rules (R), E.Sources (M))
                     then
                        Pos := R;
                        exit;
                     end if;
                  end loop;
                  if Pos = 0 or else Mapped (Pos) then
                     CFail (L, Load_Bad_Correlation, 0);
                     return;
                  end if;
                  Mapped (Pos) := True;
                  Fields (Pos) := E.Fields (M);
               end;
            end loop;
            E.Has := Mapped;
            E.Fields := Fields;
         end;
      end loop;
   end Finalize_Aliases;

   procedure Set_Kind (L : in out CLoader; Text : String; Loc : Natural) is
   begin
      if Text = "event_count" then
         L.Spec.Typ := Correlation_Spec.Event_Count;
      elsif Text = "value_count" then
         L.Spec.Typ := Correlation_Spec.Value_Count;
      elsif Text = "temporal" then
         L.Spec.Typ := Correlation_Spec.Temporal;
      elsif Text = "temporal_ordered" then
         L.Spec.Typ := Correlation_Spec.Temporal_Ordered;
      elsif Text = "value_sum" then
         L.Spec.Typ := Correlation_Spec.Value_Sum;
      elsif Text = "value_avg" then
         L.Spec.Typ := Correlation_Spec.Value_Avg;
      elsif Text = "value_percentile" then
         L.Spec.Typ := Correlation_Spec.Value_Percentile;
      else
         CFail (L, Load_Unsupported_Correlation, Loc);
      end if;
   end Set_Kind;

   function Is_Comparator (Key : String) return Boolean is
     (Key = "gt" or else Key = "gte" or else Key = "lt"
      or else Key = "lte" or else Key = "eq" or else Key = "neq");

   function Cmp_Of (Key : String) return Correlation_Spec.Compare is
   begin
      if Key = "gt" then
         return Threshold.Cmp_GT;
      elsif Key = "gte" then
         return Threshold.Cmp_GTE;
      elsif Key = "lt" then
         return Threshold.Cmp_LT;
      elsif Key = "lte" then
         return Threshold.Cmp_LTE;
      elsif Key = "eq" then
         return Threshold.Cmp_EQ;
      else
         return Threshold.Cmp_NEQ;
      end if;
   end Cmp_Of;

   procedure Handle_Correlation_Scalar
     (L : in out CLoader; Key : String; Text : String; Loc : Natural)
   is
   begin
      if Key = "type" then
         if L.Seen_Type then
            CFail (L, Load_Bad_Correlation, Loc);
            return;
         end if;
         Set_Kind (L, Text, Loc);
         L.Seen_Type := L.Error = Load_Ok;
      elsif Key = "timespan" then
         if L.Seen_Timespan then
            CFail (L, Load_Bad_Correlation, Loc);
            return;
         end if;
         declare
            T  : Natural;
            Ok : Boolean;
         begin
            Parse_Timeframe (Text, T, Ok);
            if not Ok then
               CFail (L, Load_Bad_Correlation, Loc);
               return;
            end if;
            L.Spec.Timespan := T;
            L.Seen_Timespan := True;
         end;
      elsif Key = "rules" or else Key = "group-by"
        or else Key = "condition" or else Key = "aliases"
      then
         CFail (L, Load_Bad_Correlation, Loc);
      else
         CFail (L, Load_Unsupported_Correlation, Loc);
      end if;
   end Handle_Correlation_Scalar;

   procedure Handle_Condition_Scalar
     (L : in out CLoader; Key : String; Text : String; Loc : Natural)
   is
   begin
      if Key = "field" then
         if L.Seen_Field then
            CFail (L, Load_Bad_Correlation, Loc);
            return;
         end if;
         Add_Field (L, Text, Loc);
      elsif Key = "percentile" then
         if L.Seen_Percentile then
            CFail (L, Load_Bad_Correlation, Loc);
            return;
         end if;
         declare
            V  : Natural;
            Ok : Boolean;
         begin
            Parse_Natural_Text (Text, V, Ok);
            if not Ok or else V not in 1 .. 100 then
               CFail (L, Load_Bad_Correlation, Loc);
               return;
            end if;
            L.Spec.Percentile := V;
            L.Seen_Percentile := True;
         end;
      elsif Is_Comparator (Key) then
         if L.Seen_Cmp then
            CFail (L, Load_Bad_Correlation, Loc);
            return;
         end if;
         declare
            V  : Natural;
            Ok : Boolean;
         begin
            Parse_Natural_Text (Text, V, Ok);
            if not Ok then
               CFail (L, Load_Bad_Correlation, Loc);
               return;
            end if;
            L.Spec.Cmp := Cmp_Of (Key);
            L.Spec.Threshold := V;
            L.Seen_Cmp := True;
         end;
      else
         CFail (L, Load_Unsupported_Correlation, Loc);
      end if;
   end Handle_Condition_Scalar;

   procedure Handle_Scalar
     (L : in out CLoader; Text : String; Loc : Natural)
   is
   begin
      if L.Depth = 0 then
         CFail (L, Load_Bad_Correlation, Loc);
         return;
      end if;
      declare
         Kind    : constant CFrame_Kind := L.Frames (L.Depth).Kind;
         Key     : constant String := Key_Of (L.Frames (L.Depth));
         Expects : constant Boolean := L.Frames (L.Depth).Expects_Key;
      begin
         if Kind = CF_Skip then
            return;
         elsif Kind = CF_Rules then
            Add_Rule (L, Text, Loc);
            return;
         elsif Kind = CF_Groups then
            Add_Group (L, Text, Loc);
            return;
         elsif Kind = CF_Fields then
            Add_Field (L, Text, Loc);
            return;
         elsif Expects then
            Set_Key (L, Text, Loc);
            return;
         end if;
         if Kind = CF_Root then
            if Key = "correlation" then
               CFail (L, Load_Bad_Correlation, Loc);
            end if;
         elsif Kind = CF_Correlation then
            Handle_Correlation_Scalar (L, Key, Text, Loc);
         elsif Kind = CF_Condition then
            Handle_Condition_Scalar (L, Key, Text, Loc);
         elsif Kind = CF_Alias then
            Add_Alias_Mapping
              (L, L.Frames (L.Depth).Alias_Index, Key, Text, Loc);
         elsif Kind = CF_Aliases then
            CFail (L, Load_Bad_Correlation, Loc);
         end if;
         if L.Error = Load_Ok then
            L.Frames (L.Depth).Expects_Key := True;
         end if;
      end;
   end Handle_Scalar;

   procedure Handle_Mapping_Start (L : in out CLoader; Loc : Natural) is
   begin
      if L.Depth = 0 then
         CFail (L, Load_Bad_Correlation, Loc);
         return;
      end if;
      declare
         Kind    : constant CFrame_Kind := L.Frames (L.Depth).Kind;
         Key     : constant String := Key_Of (L.Frames (L.Depth));
         Expects : constant Boolean := L.Frames (L.Depth).Expects_Key;
      begin
         if Kind = CF_Skip then
            L.Frames (L.Depth).Skip_Nesting :=
              L.Frames (L.Depth).Skip_Nesting + 1;
            return;
         elsif Kind = CF_Rules or else Kind = CF_Groups
           or else Kind = CF_Fields or else Kind = CF_Alias
         then
            CFail (L, Load_Bad_Correlation, Loc);
            return;
         elsif Kind = CF_Aliases then
            if Expects then
               CFail (L, Load_Bad_Correlation, Loc);
               return;
            end if;
            Add_Alias (L, Key, Loc);
            if L.Error = Load_Ok then
               L.Frames (L.Depth).Expects_Key := True;
               Push (L, CF_Alias, Loc);
               L.Frames (L.Depth).Alias_Index :=
                 L.Spec.Aliases_Count;
            end if;
            return;
         elsif Expects then
            if Kind = CF_Root then
               --  The document-level mapping; the root frame already
               --  represents it, so keys follow immediately.
               return;
            end if;
            CFail (L, Load_Bad_Correlation, Loc);
            return;
         end if;
         L.Frames (L.Depth).Expects_Key := True;
         if Kind = CF_Root then
            if Key = "correlation" then
               if L.Seen_Correlation then
                  CFail (L, Load_Bad_Correlation, Loc);
                  return;
               end if;
               L.Seen_Correlation := True;
               Push (L, CF_Correlation, Loc);
            else
               Push (L, CF_Skip, Loc);
               if L.Error = Load_Ok then
                  L.Frames (L.Depth).Skip_Nesting := 1;
               end if;
            end if;
         elsif Kind = CF_Correlation then
            if Key = "condition" then
               if L.Seen_Condition then
                  CFail (L, Load_Bad_Correlation, Loc);
                  return;
               end if;
               L.Seen_Condition := True;
               Push (L, CF_Condition, Loc);
            elsif Key = "aliases" then
               if L.Seen_Aliases then
                  CFail (L, Load_Bad_Correlation, Loc);
                  return;
               end if;
               L.Seen_Aliases := True;
               Push (L, CF_Aliases, Loc);
            else
               CFail (L, Load_Unsupported_Correlation, Loc);
            end if;
         else
            CFail (L, Load_Bad_Correlation, Loc);
         end if;
      end;
   end Handle_Mapping_Start;

   procedure Handle_Sequence_Start (L : in out CLoader; Loc : Natural) is
   begin
      if L.Depth = 0 then
         CFail (L, Load_Bad_Correlation, Loc);
         return;
      end if;
      declare
         Kind    : constant CFrame_Kind := L.Frames (L.Depth).Kind;
         Key     : constant String := Key_Of (L.Frames (L.Depth));
         Expects : constant Boolean := L.Frames (L.Depth).Expects_Key;
      begin
         if Kind = CF_Skip then
            L.Frames (L.Depth).Skip_Nesting :=
              L.Frames (L.Depth).Skip_Nesting + 1;
            return;
         elsif Kind = CF_Rules or else Kind = CF_Groups then
            CFail (L, Load_Bad_Correlation, Loc);
            return;
         elsif Kind = CF_Fields then
            CFail (L, Load_Bad_Correlation, Loc);
            return;
         elsif Kind = CF_Alias or else Kind = CF_Aliases then
            CFail (L, Load_Bad_Correlation, Loc);
            return;
         elsif Expects then
            CFail (L, Load_Bad_Correlation, Loc);
            return;
         end if;
         L.Frames (L.Depth).Expects_Key := True;
         if Kind = CF_Root then
            if Key = "correlation" then
               CFail (L, Load_Bad_Correlation, Loc);
               return;
            end if;
            Push (L, CF_Skip, Loc);
            if L.Error = Load_Ok then
               L.Frames (L.Depth).Skip_Nesting := 1;
            end if;
         elsif Kind = CF_Correlation then
            if Key = "rules" then
               if L.Seen_Rules then
                  CFail (L, Load_Bad_Correlation, Loc);
                  return;
               end if;
               L.Seen_Rules := True;
               Push (L, CF_Rules, Loc);
            elsif Key = "group-by" then
               if L.Seen_Groups then
                  CFail (L, Load_Bad_Correlation, Loc);
                  return;
               end if;
               L.Seen_Groups := True;
               Push (L, CF_Groups, Loc);
            elsif Key = "condition" then
               CFail (L, Load_Bad_Correlation, Loc);
            elsif Key = "aliases" then
               CFail (L, Load_Bad_Correlation, Loc);
            else
               CFail (L, Load_Unsupported_Correlation, Loc);
            end if;
         elsif Kind = CF_Condition then
            if Key = "field" then
               if L.Seen_Field then
                  CFail (L, Load_Bad_Correlation, Loc);
                  return;
               end if;
               Push (L, CF_Fields, Loc);
            else
               CFail (L, Load_Unsupported_Correlation, Loc);
            end if;
         else
            CFail (L, Load_Bad_Correlation, Loc);
         end if;
      end;
   end Handle_Sequence_Start;

   procedure Handle_Collection_End
     (L : in out CLoader; Is_Mapping : Boolean; Loc : Natural)
   is
   begin
      if L.Depth = 0 then
         CFail (L, Load_Bad_Correlation, Loc);
         return;
      end if;
      declare
         Kind : constant CFrame_Kind := L.Frames (L.Depth).Kind;
         Nest : constant Natural := L.Frames (L.Depth).Skip_Nesting;
      begin
         if Kind = CF_Skip then
            if Nest <= 1 then
               Pop (L, Loc);
            else
               L.Frames (L.Depth).Skip_Nesting := Nest - 1;
            end if;
            return;
         end if;
         if Is_Mapping then
            if Kind = CF_Rules or else Kind = CF_Groups
              or else Kind = CF_Fields
            then
               CFail (L, Load_Bad_Correlation, Loc);
               return;
            end if;
         else
            if Kind /= CF_Rules and then Kind /= CF_Groups
              and then Kind /= CF_Fields
            then
               CFail (L, Load_Bad_Correlation, Loc);
               return;
            end if;
         end if;
         Pop (L, Loc);
      end;
   end Handle_Collection_End;

   procedure Load_Correlation
     (YAML_Text : String;
      Spec      : out Correlation_Spec.Spec;
      Error     : out Load_Error;
      Detail    : out Natural)
   is
      P  : Instance;
      L  : CLoader;
      Ev : Yaml.Event;
   begin
      Spec := Correlation_Spec.Empty_Spec;
      P.Set_Input (YAML_Text);
      Push (L, CF_Root, 0);
      loop
         begin
            Ev := P.Next;
         exception
            when Yaml.Lexer_Error | Yaml.Parser_Error =>
               CFail (L, Load_YAML_Error,
                      Natural (P.Current_Lexer_Token_Start.Index));
               exit;
         end;
         case Ev.Kind is
            when Yaml.Stream_End =>
               exit;
            when Yaml.Stream_Start | Yaml.Document_Start
               | Yaml.Annotation_Start | Yaml.Annotation_End =>
               null;
            when Yaml.Document_End =>
               exit;
            when Yaml.Alias =>
               CFail (L, Load_YAML_Error,
                      Natural (Ev.Start_Position.Index));
               exit;
            when Yaml.Scalar =>
               Handle_Scalar
                 (L, Ev.Content.Value.Data.all,
                  Natural (Ev.Start_Position.Index));
            when Yaml.Mapping_Start =>
               Handle_Mapping_Start
                 (L, Natural (Ev.Start_Position.Index));
            when Yaml.Mapping_End =>
               Handle_Collection_End
                 (L, True, Natural (Ev.Start_Position.Index));
            when Yaml.Sequence_Start =>
               Handle_Sequence_Start
                 (L, Natural (Ev.Start_Position.Index));
            when Yaml.Sequence_End =>
               Handle_Collection_End
                 (L, False, Natural (Ev.Start_Position.Index));
         end case;
         exit when L.Error /= Load_Ok;
      end loop;

      if L.Error = Load_Ok then
         if not L.Seen_Correlation then
            CFail (L, Load_Empty_Correlation, 0);
         elsif not L.Seen_Type
           or else not L.Seen_Rules or else L.Spec.Rule_Count = 0
           or else not L.Seen_Groups or else L.Spec.Groups_Count = 0
           or else not L.Seen_Timespan or else L.Spec.Timespan = 0
         then
            CFail (L, Load_Bad_Correlation, 0);
         elsif L.Spec.Typ = Correlation_Spec.Event_Count then
            if not L.Seen_Condition or else not L.Seen_Cmp then
               CFail (L, Load_Bad_Correlation, 0);
            elsif L.Seen_Field or else L.Seen_Percentile then
               CFail (L, Load_Bad_Correlation, 0);
            end if;
         elsif L.Spec.Typ = Correlation_Spec.Value_Count then
            if not L.Seen_Condition or else not L.Seen_Cmp then
               CFail (L, Load_Bad_Correlation, 0);
            elsif L.Spec.Field_Count = 0 then
               CFail (L, Load_Bad_Correlation, 0);
            elsif L.Seen_Percentile then
               CFail (L, Load_Bad_Correlation, 0);
            end if;
         elsif L.Spec.Typ in Correlation_Spec.Value_Sum
           | Correlation_Spec.Value_Avg | Correlation_Spec.Value_Percentile
         then
            if not L.Seen_Condition or else not L.Seen_Cmp then
               CFail (L, Load_Bad_Correlation, 0);
            elsif L.Spec.Field_Count = 0 then
               CFail (L, Load_Bad_Correlation, 0);
            elsif L.Seen_Percentile
              and then L.Spec.Typ /= Correlation_Spec.Value_Percentile
            then
               CFail (L, Load_Bad_Correlation, 0);
            end if;
         else
            if L.Seen_Condition or else L.Seen_Field
              or else L.Seen_Percentile
            then
               CFail (L, Load_Unsupported_Correlation, 0);
            end if;
         end if;
      end if;

      if L.Error = Load_Ok then
         Finalize_Aliases (L);
      end if;

      if L.Error = Load_Ok then
         Spec := L.Spec;
      else
         Spec := Correlation_Spec.Empty_Spec;
      end if;
      Error := L.Error;
      Detail := L.Detail;
   exception
      when others =>
         Spec := Correlation_Spec.Empty_Spec;
         Error := Load_Internal;
         Detail := 0;
   end Load_Correlation;


   ---------------------
   --  Stream loader  --
   ---------------------

   procedure Load_Stream
     (YAML_Text     : String;
      On_Detection  : Detection_Handler := null;
      On_Correlation : Correlation_Handler := null;
      Count         : out Natural;
      Error         : out Load_Error;
      Detail        : out Natural)
   is
      Doc_Start : Integer := YAML_Text'First;
      Pos       : Integer := YAML_Text'First;
      Line_Start, Line_End : Integer;

      function Has_Content (First, Last : Integer) return Boolean is
         In_Comment : Boolean := False;
      begin
         if First > Last then
            return False;
         end if;
         for I in First .. Last loop
            if YAML_Text (I) = ASCII.LF then
               In_Comment := False;
            elsif not In_Comment then
               if YAML_Text (I) = '#' then
                  In_Comment := True;
               elsif YAML_Text (I) not in ' ' | ASCII.HT | ASCII.CR then
                  return True;
               end if;
            end if;
         end loop;
         return False;
      end Has_Content;

      function Is_Marker
        (First, Last : Integer; Marker : String) return Boolean
      is
         Stop : Integer := Last;
      begin
         while Stop >= First
           and then YAML_Text (Stop) in ' ' | ASCII.HT | ASCII.CR
         loop
            Stop := Stop - 1;
         end loop;
         if Stop - First + 1 < Marker'Length
           or else YAML_Text (First .. First + Marker'Length - 1) /= Marker
         then
            return False;
         end if;
         return Stop - First + 1 = Marker'Length
           or else YAML_Text (First + Marker'Length) in ' ' | ASCII.HT;
      end Is_Marker;

      procedure Fail (E : Load_Error; Loc : Natural) is
      begin
         if Error = Load_Ok then
            Error := E;
            Detail := (if Loc = 0 then 0 else Loc);
         end if;
      end Fail;

      procedure Deliver (First, Last : Integer) is
         Rule : E.Compiled_Rule;
         Spec : Correlation_Spec.Spec;
         E    : Load_Error;
         D    : Natural;
      begin
         if Error /= Load_Ok or else not Has_Content (First, Last) then
            return;
         end if;
         if Count = Max_Documents then
            Fail (Load_Too_Many_Documents, 0);
            return;
         end if;

         Load_Correlation (YAML_Text (First .. Last), Spec, E, D);
         if E = Load_Ok then
            Count := Count + 1;
            if On_Correlation /= null then
               On_Correlation (Spec);
            end if;
            return;
         elsif E /= Load_Empty_Correlation then
            Fail (E, (if D = 0 then 0 else First + D - 1));
            return;
         end if;

         Load_Detection (YAML_Text (First .. Last), Rule, E, D);
         if E /= Load_Ok then
            Fail (E, (if D = 0 then 0 else First + D - 1));
            return;
         end if;
         Count := Count + 1;
         if On_Detection /= null then
            On_Detection (Rule);
         end if;
      end Deliver;

   begin
      Count := 0;
      Error := Load_Ok;
      Detail := 0;
      if YAML_Text'Length = 0 then
         Fail (Load_Empty_Rule, 0);
         return;
      end if;

      while Pos <= YAML_Text'Last and then Error = Load_Ok loop
         Line_Start := Pos;
         while Pos <= YAML_Text'Last
           and then YAML_Text (Pos) /= ASCII.LF
         loop
            Pos := Pos + 1;
         end loop;
         Line_End := Pos - 1;

         if Is_Marker (Line_Start, Line_End, "---") then
            Deliver (Doc_Start, Line_Start - 1);
            if Pos <= YAML_Text'Last then
               Pos := Pos + 1;
            end if;
            Doc_Start := Pos;
         elsif Is_Marker (Line_Start, Line_End, "...") then
            Deliver (Doc_Start, Line_Start - 1);
            if Pos <= YAML_Text'Last then
               Pos := Pos + 1;
            end if;
            Doc_Start := Pos;
         elsif Pos <= YAML_Text'Last then
            Pos := Pos + 1;
         end if;
      end loop;

      if Error = Load_Ok then
         Deliver (Doc_Start, YAML_Text'Last);
      end if;
      if Error = Load_Ok and then Count = 0 then
         Fail (Load_Empty_Rule, 0);
      end if;
   end Load_Stream;

end Sigma_Verdict.Boundary;

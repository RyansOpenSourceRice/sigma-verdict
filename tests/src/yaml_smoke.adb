with Ada.Text_IO;
with Sigma_Verdict.Boundary;
with Sigma_Verdict.Defaults;

--  Loads corpus rules end to end: YAML text -> Compiled_Rule -> verdict.
procedure Yaml_Smoke is

   use Sigma_Verdict.Defaults.Engine;
   use Sigma_Verdict.Boundary;

   Rule  : E.Compiled_Rule;
   Event : Event_Record;
   R     : Eval_Result;

   procedure Check (Cond : Boolean; Name : String) is
   begin
      if not Cond then
         raise Program_Error with "FAILED: " & Name;
      end if;
   end Check;

   procedure Load_File (Path : String; Want : Load_Error := Load_Ok) is
      F      : Ada.Text_IO.File_Type;
      Text   : String (1 .. 4096);
      Last   : Natural := 0;
      Error  : Load_Error;
      Detail : Natural;
   begin
      Ada.Text_IO.Open (F, Ada.Text_IO.In_File, Path);
      while not Ada.Text_IO.End_Of_File (F) loop
         declare
            Line : constant String := Ada.Text_IO.Get_Line (F);
         begin
            exit when Last + Line'Length + 1 > Text'Last;
            Text (Last + 1 .. Last + Line'Length) := Line;
            Last := Last + Line'Length;
            Text (Last + 1) := ASCII.LF;
            Last := Last + 1;
         end;
      end loop;
      Ada.Text_IO.Close (F);
      Load_Detection (Text (1 .. Last), Rule, Error, Detail);
      if Error /= Want then
         Ada.Text_IO.Put_Line ("UNEXPECTED LOAD: " & Load_Error'Image (Error) &
                                 " at" & Natural'Image (Detail));
         raise Program_Error with "yaml load failed: " & Path;
      end if;
   end Load_File;

   procedure Set_Event
     (Id      : Integer;
      Cmd     : String;
      Has_Cmd : Boolean := True;
      Ip      : String := "";
      Parent  : String := "")
   is
      Slot : Positive := 1;
   begin
      Event.Count := 1;
      Event.Fields (1).Name := To_Field_Name ("EventID").Value;
      Event.Fields (1).Value := (Kind => V_Int, Int_Value => Id);
      if Has_Cmd then
         Slot := Slot + 1;
         Event.Fields (Slot).Name := To_Field_Name ("CommandLine").Value;
         Event.Fields (Slot).Value :=
           (Kind => V_Text, Text_Value => To_Event_Text (Cmd).Value);
         Event.Count := Event.Count + 1;
      end if;
      if Ip'Length > 0 then
         Slot := Slot + 1;
         Event.Fields (Slot).Name := To_Field_Name ("SourceIp").Value;
         Event.Fields (Slot).Value :=
           (Kind => V_Text, Text_Value => To_Event_Text (Ip).Value);
         Event.Count := Event.Count + 1;
      end if;
      if Parent'Length > 0 then
         Slot := Slot + 1;
         Event.Fields (Slot).Name :=
           To_Field_Name ("ParentCommandLine").Value;
         Event.Fields (Slot).Value :=
           (Kind => V_Text, Text_Value => To_Event_Text (Parent).Value);
         Event.Count := Event.Count + 1;
      end if;
   end Set_Event;

begin
   --  contains (existing rule).
   Load_File ("tests/corpus/4728_whoami.yml");
   Ada.Text_IO.Put_Line ("loaded selections:" &
                           Selection_Count'Image (Rule.Sel_Count));
   Set_Event (4728, "whoami /priv");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then R.Matched, "whoami match");

   --  exists false: matches only when CommandLine is absent.
   Load_File ("tests/corpus/4728_nocmd.yml");
   Set_Event (4728, "", Has_Cmd => False);
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then R.Matched, "nocmd absent match");
   Set_Event (4728, "whoami");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then not R.Matched,
          "nocmd present no match");

   --  cased contains: exact case required.
   Load_File ("tests/corpus/4728_cased.yml");
   Set_Event (4728, "run WHOAMI");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then R.Matched, "cased match");
   Set_Event (4728, "run whoami");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then not R.Matched, "cased mismatch");

   --  contains all: every list item must match.
   Load_File ("tests/corpus/4728_all.yml");
   Set_Event (4728, "whoami /priv");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then R.Matched, "all both present");
   Set_Event (4728, "whoami /all");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then not R.Matched, "all one missing");

   --  ---- P1b: value views, end to end ----

   --  windash placeholder: the slash form matches, the literal
   --  reading stays intact.
   Load_File ("tests/corpus/4728_windash.yml");
   Set_Event (4728, "run /nop /quiet");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then R.Matched, "windash e2e slash");
   Set_Event (4728, "run nop");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then not R.Matched,
          "windash e2e absent");

   --  wide replaces the value: interleaved bytes match, plain does not.
   Load_File ("tests/corpus/4728_wide.yml");
   Set_Event (4728, "xxA" & Character'Val (0) &
                      "B" & Character'Val (0) & "yy");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then R.Matched, "wide e2e");
   Set_Event (4728, "xxAByy");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then not R.Matched,
          "wide e2e plain");

   --  utf16: exact bytes including the BOM.
   Load_File ("tests/corpus/4728_utf16.yml");
   Set_Event (4728, Character'Val (16#FF#) & Character'Val (16#FE#) &
                       "A" & Character'Val (0) &
                       "B" & Character'Val (0));
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then R.Matched, "utf16 e2e");
   Set_Event (4728, "A" & Character'Val (0) &
                      "B" & Character'Val (0));
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then not R.Matched,
          "utf16 e2e no bom");

   --  base64: digest matches, the plain value does not.
   Load_File ("tests/corpus/4728_base64.yml");
   Set_Event (4728, "log d2hvYW1p end");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then R.Matched, "base64 e2e");
   Set_Event (4728, "run whoami");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then not R.Matched,
          "base64 e2e plain");

   --  base64offset: every phase matches through the same rule.
   Load_File ("tests/corpus/4728_b64offset.yml");
   Set_Event (4728, "xxd2hvYW1p");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then R.Matched, "b64offset e2e 0");
   Set_Event (4728, "xxdob2Fta");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then R.Matched, "b64offset e2e 1");
   Set_Event (4728, "xx3aG9hbW");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then R.Matched, "b64offset e2e 2");
   Set_Event (4728, "run whoami");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then not R.Matched,
          "b64offset e2e plain");

   --  Loader rejections for malformed view rules.
   Load_File ("tests/corpus/4728_windash4.yml", Load_Bad_Value);
   Ada.Text_IO.Put_Line ("rejected: windash over-limit");
   Load_File ("tests/corpus/4728_wide_bad.yml", Load_Bad_Value);
   Ada.Text_IO.Put_Line ("rejected: wide non-ascii");
   Load_File ("tests/corpus/4728_intview.yml", Load_Bad_Value);
   Ada.Text_IO.Put_Line ("rejected: view over integer");
   Load_File ("tests/corpus/4728_b64offset_list.yml",
              Load_Unsupported_Chain);
   Ada.Text_IO.Put_Line ("rejected: base64offset over list");

   --  ---- P2: comparisons + CIDR, end to end ----

   --  gt: strictly greater EventIDs match.
   Load_File ("tests/corpus/4728_gt.yml");
   Set_Event (4728, "run whoami");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then R.Matched, "gt e2e match");
   Set_Event (4727, "run whoami");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then not R.Matched, "gt e2e no");

   --  gte: equality is included.
   Load_File ("tests/corpus/4728_gte.yml");
   Set_Event (4728, "run whoami");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then R.Matched, "gte e2e equal");
   Set_Event (4727, "run whoami");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then not R.Matched, "gte e2e below");

   --  lt: strictly below matches.
   Load_File ("tests/corpus/4728_lt.yml");
   Set_Event (4727, "run whoami");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then R.Matched, "lt e2e below");
   Set_Event (4728, "run whoami");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then not R.Matched, "lt e2e equal");

   --  lte: equality is included.
   Load_File ("tests/corpus/4728_lte.yml");
   Set_Event (4728, "run whoami");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then R.Matched, "lte e2e equal");
   Set_Event (4729, "run whoami");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then not R.Matched, "lte e2e above");

   --  startswith / endswith anchor at the expected edge.
   Load_File ("tests/corpus/4728_startswith.yml");
   Set_Event (4728, "cmd /c whoami");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then R.Matched, "startswith e2e");
   Set_Event (4728, "run cmd /c whoami");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then not R.Matched,
          "startswith e2e no");
   Load_File ("tests/corpus/4728_endswith.yml");
   Set_Event (4728, "whoami /all");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then R.Matched, "endswith e2e");
   Set_Event (4728, "whoami /all extra");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then not R.Matched,
          "endswith e2e no");

   --  utf16be: big-endian NUL interleave, no BOM.
   Load_File ("tests/corpus/4728_utf16be.yml");
   Set_Event (4728, Character'Val (0) & "A" & Character'Val (0) & "B");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then R.Matched, "utf16be e2e");
   Set_Event (4728, "AB");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then not R.Matched,
          "utf16be e2e plain");

   --  utf16le is a canonical token (wide is its alias).
   Load_File ("tests/corpus/4728_utf16le.yml");
   Set_Event (4728, "A" & Character'Val (0) & "B" & Character'Val (0));
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then R.Matched, "utf16le e2e");
   Set_Event (4728, "AB");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then not R.Matched,
          "utf16le e2e plain");

   --  IPv4 CIDR: inside matches, outside and garbage do not.
   Load_File ("tests/corpus/4728_cidr4.yml");
   Set_Event (4728, "x", Ip => "10.1.2.3");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then R.Matched, "cidr4 e2e match");
   Set_Event (4728, "x", Ip => "11.0.0.1");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then not R.Matched, "cidr4 e2e no");
   Set_Event (4728, "x", Ip => "not.an.ip");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then not R.Matched,
          "cidr4 e2e malformed");

   --  IPv6 CIDR end to end.
   Load_File ("tests/corpus/4728_cidr6.yml");
   Set_Event (4728, "x", Ip => "2001:db8::1");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then R.Matched, "cidr6 e2e match");
   Set_Event (4728, "x", Ip => "2001:db9::1");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then not R.Matched, "cidr6 e2e no");

   --  Host bits mask: 192.168.1.1/24 covers .99 (lenient, see DESIGN).
   Load_File ("tests/corpus/4728_cidr_host.yml");
   Set_Event (4728, "x", Ip => "192.168.1.99");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then R.Matched, "cidr host e2e");

   --  Loader rejections for malformed comparison/CIDR rules.
   Load_File ("tests/corpus/4728_gt_quoted.yml", Load_Bad_Integer);
   Ada.Text_IO.Put_Line ("rejected: quoted comparison value");
   Load_File ("tests/corpus/4728_gt_big.yml", Load_Bad_Integer);
   Ada.Text_IO.Put_Line ("rejected: over-range comparison value");
   Load_File ("tests/corpus/4728_cidr_bad.yml", Load_Bad_Value);
   Ada.Text_IO.Put_Line ("rejected: bad CIDR prefix");
   Load_File ("tests/corpus/4728_cidr_zeros.yml", Load_Bad_Value);
   Ada.Text_IO.Put_Line ("rejected: leading-zero octet");
   Load_File ("tests/corpus/4728_gtcidr.yml", Load_Unsupported_Chain);
   Ada.Text_IO.Put_Line ("rejected: mixed operator chain");

   --  ---- P3a: wildcards + re, end to end ----

   --  Implicit glob, fully anchored: matches inside, not outside.
   Load_File ("tests/corpus/4728_wild.yml");
   Set_Event (4728, "whoami as admin");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then R.Matched, "wild e2e match");
   Set_Event (4728, "run whoami as admin");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then not R.Matched,
          "wild e2e anchored");
   Set_Event (4728, "whoami as adm");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then not R.Matched, "wild e2e short");

   --  Wildcards compose with contains, over a list.
   Load_File ("tests/corpus/4728_wild_contains.yml");
   Set_Event (4728, "run evil tool");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then R.Matched,
          "wild contains e2e evil");
   Set_Event (4728, "run bad1.exe now");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then R.Matched,
          "wild contains e2e quest");
   Set_Event (4728, "run good");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then not R.Matched,
          "wild contains e2e miss");

   --  Escaped wildcards are literal (backslash consumed).
   Load_File ("tests/corpus/4728_wild_escape.yml");
   Set_Event (4728, "a*b\c");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then R.Matched, "wild escape e2e");
   Set_Event (4728, "axbxc");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then not R.Matched,
          "wild escape e2e miss");

   --  Cased glob: case matters, anchoring still full.
   Load_File ("tests/corpus/4728_wild_cased.yml");
   Set_Event (4728, "Whoami");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then R.Matched, "wild cased e2e");
   Set_Event (4728, "whoami");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then not R.Matched,
          "wild cased e2e miss");

   --  Regex: character class plus counted repetition, anchored.
   --  Case-sensitive by default (spec).
   Load_File ("tests/corpus/4728_re.yml");
   Set_Event (4728, "abc42");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then R.Matched, "re e2e match");
   Set_Event (4728, "ABC42");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then not R.Matched,
          "re e2e case sensitive");
   Set_Event (4728, "ab4");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then not R.Matched, "re e2e short");

   --  re|i folds case.
   Load_File ("tests/corpus/4728_re_i.yml");
   Set_Event (4728, "ABC42");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then R.Matched, "re i e2e");

   --  re|m anchors per line.
   Load_File ("tests/corpus/4728_re_m.yml");
   Set_Event (4728, "ok" & ASCII.LF & "evil" & ASCII.LF & "xx");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then R.Matched, "re m e2e");
   Set_Event (4728, "ok evil xx");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then not R.Matched, "re m e2e miss");

   --  re|s lets dot cross newlines.
   Load_File ("tests/corpus/4728_re_s.yml");
   Set_Event (4728, "a" & ASCII.LF & "b");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then R.Matched, "re s e2e");

   --  Regex over a list: OR by default, AND with all.
   Load_File ("tests/corpus/4728_re_list.yml");
   Set_Event (4728, "evilxx");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then R.Matched, "re list e2e first");
   Set_Event (4728, "xxgood");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then R.Matched, "re list e2e second");
   Set_Event (4728, "xxevil");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then not R.Matched,
          "re list e2e anchored");
   Load_File ("tests/corpus/4728_re_all.yml");
   Set_Event (4728, "ab");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then R.Matched, "re all e2e");
   Set_Event (4728, "a");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then not R.Matched, "re all e2e no");

   --  A pattern/view mix loads, then fails closed at match time.
   Load_File ("tests/corpus/4728_pattern_view.yml");
   Set_Event (4728, "a*b");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_Unsupported_Modifier and then not R.Matched,
          "pattern view unsupported");

   --  ---- P3b: fieldref + expand, end to end ----

   --  fieldref compares two event fields for equality; a missing
   --  target is a clean miss, never an error.
   Load_File ("tests/corpus/4728_fieldref.yml");
   Set_Event (4728, "whoami", Parent => "whoami");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then R.Matched, "fieldref e2e equal");
   Set_Event (4728, "whoami", Parent => "other");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then not R.Matched,
          "fieldref e2e differ");
   Set_Event (4728, "whoami");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then not R.Matched,
          "fieldref e2e missing target");

   --  Anchor matchers compose with fieldref: the target's runtime
   --  text runs through contains here.
   Load_File ("tests/corpus/4728_fieldref_contains.yml");
   Set_Event (4728, "run whoami now", Parent => "whoami");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then R.Matched,
          "fieldref contains e2e hit");
   Set_Event (4728, "run office now", Parent => "whoami");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then not R.Matched,
          "fieldref contains e2e miss");

   --  expand substitutes the caller-owned placeholder map; an
   --  unknown name fails closed at match time.
   Load_File ("tests/corpus/4728_expand.yml");
   declare
      Map : Placeholder_Map := Empty_Placeholders;
      Ok  : Boolean;
   begin
      Add_Placeholder (Map, To_Field_Name ("Tool").Value,
                       To_Value_Text ("mimikatz").Value, Ok);
      Check (Ok, "expand map add");
      Set_Event (4728, "run mimikatz here");
      R := Evaluate (Rule, Event, Map);
      Check (R.Error = Error_None and then R.Matched, "expand e2e hit");
      Set_Event (4728, "run office here");
      R := Evaluate (Rule, Event, Map);
      Check (R.Error = Error_None and then not R.Matched,
             "expand e2e miss");
      Set_Event (4728, "run mimikatz here");
      R := Evaluate (Rule, Event);
      Check (R.Error = Error_Unsupported_Modifier and then not R.Matched,
             "expand e2e unknown name");
   end;

   --  expand over a list: any template may match; a span-free item
   --  is a degenerate template matching itself.
   Load_File ("tests/corpus/4728_expand_list.yml");
   declare
      Map : Placeholder_Map := Empty_Placeholders;
      Ok  : Boolean;
   begin
      Add_Placeholder (Map, To_Field_Name ("Tool").Value,
                       To_Value_Text ("mimikatz").Value, Ok);
      Check (Ok, "expand list map add");
      Set_Event (4728, "mimikatz /sekurlsa");
      R := Evaluate (Rule, Event, Map);
      Check (R.Error = Error_None and then R.Matched,
             "expand list e2e first");
      Set_Event (4728, "benign fallback");
      R := Evaluate (Rule, Event, Map);
      Check (R.Error = Error_None and then R.Matched,
             "expand list e2e literal");
      Set_Event (4728, "something else");
      R := Evaluate (Rule, Event, Map);
      Check (R.Error = Error_None and then not R.Matched,
             "expand list e2e miss");
   end;

   --  ---- P4a: condition grammar, end to end ----

   --  Parentheses group OR before the AND; `not` binds the group.
   --  No padding is required around the parentheses.
   Load_File ("tests/corpus/4728_paren.yml");
   Set_Event (4728, "run whoami");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then R.Matched, "paren e2e first");
   Set_Event (4728, "run hostname");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then R.Matched, "paren e2e second");
   Set_Event (4728, "run whoami benign");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then not R.Matched,
          "paren e2e not group");
   Set_Event (4728, "run office");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then not R.Matched, "paren e2e miss");

   --  `1 of them` selects every named selection.
   Load_File ("tests/corpus/4728_one_of_them.yml");
   Set_Event (4728, "run hostname");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then R.Matched, "them one e2e");
   Set_Event (4728, "run office");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then not R.Matched,
          "them one e2e miss");

   --  `all of them` requires every selection.
   Load_File ("tests/corpus/4728_all_of_them.yml");
   Set_Event (4728, "run whoami");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then R.Matched, "them all e2e");
   Set_Event (4728, "run office");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then not R.Matched,
          "them all e2e cmd miss");
   Set_Event (4729, "run whoami");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then not R.Matched,
          "them all e2e id miss");

   --  Prefix wildcards still select only the named group.
   Load_File ("tests/corpus/4728_one_of_prefix.yml");
   Set_Event (4728, "run hostname");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then R.Matched, "prefix one e2e hit");
   Set_Event (4728, "run office");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then not R.Matched,
          "prefix one e2e outside group");

   --  `all of prefix*` requires every selected name.
   Load_File ("tests/corpus/4728_all_of_prefix.yml");
   Set_Event (4728, "run whoami");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then R.Matched,
          "prefix all e2e match");
   Set_Event (4728, "run hostname");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then not R.Matched,
          "prefix all e2e miss");

   --  Condition grammar stays fail-closed.
   Load_File ("tests/corpus/4728_paren_bad.yml", Load_Unknown_Condition);
   Load_File ("tests/corpus/4728_near.yml", Load_Unknown_Condition);
   Ada.Text_IO.Put_Line ("rejected: near condition");
   --  neq is a standard 2.1 generic/numeric modifier.
   Load_File ("tests/corpus/4728_neq.yml");
   Set_Event (4738, "run hostname");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then R.Matched, "neq e2e match");
   Set_Event (4738, "whoami");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then not R.Matched,
          "neq e2e value equal");
   Set_Event (4728, "run hostname");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then not R.Matched,
          "neq e2e id equal");

   Load_File ("tests/corpus/4728_neq_list.yml");
   Set_Event (4728, "ipconfig");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then R.Matched, "neq list match");
   Set_Event (4728, "hostname");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then not R.Matched,
          "neq list excluded");

   Load_File ("tests/corpus/4728_fieldref_neq.yml");
   Set_Event (4728, "cmd-a", Parent => "cmd-b");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then R.Matched, "fieldref neq match");
   Set_Event (4728, "cmd-a", Parent => "cmd-a");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then not R.Matched,
          "fieldref neq equal");

   --  A timestamp part on a numeric field is a clean non-match at
   --  runtime (the loader cannot know event types).
   Load_File ("tests/corpus/4728_time_bad.yml");
   Set_Event (4728, "x");
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then not R.Matched,
          "time part type mismatch");

   --  Timestamp parts extract calendar components from ISO text.
   Load_File ("tests/corpus/4728_time_parts.yml");
   Event.Count := 1;
   Event.Fields (1).Name := To_Field_Name ("Timestamp").Value;
   Event.Fields (1).Value :=
     (Kind => V_Text,
      Text_Value => To_Event_Text ("2024-03-04T12:34:56Z").Value);
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then R.Matched, "time part e2e");
   Event.Fields (1).Value :=
     (Kind => V_Text,
      Text_Value => To_Event_Text ("2024-03-04T13:34:56Z").Value);
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then not R.Matched,
          "time part hour miss");
   Event.Fields (1).Value :=
     (Kind => V_Text,
      Text_Value => To_Event_Text ("not-a-timestamp").Value);
   R := Evaluate (Rule, Event);
   Check (R.Error = Error_None and then not R.Matched,
          "time part malformed");
   Ada.Text_IO.Put_Line ("rejected: unbalanced condition paren");

   --  Legacy Sigma v1 `count()` aggregation is not part of the
   --  2.x grammar; every variant is rejected at load.
   Load_File ("tests/corpus/4728_count.yml", Load_Unknown_Condition);
   Load_File ("tests/corpus/4728_count_bare.yml", Load_Unknown_Condition);
   Load_File ("tests/corpus/4728_count_group.yml", Load_Unknown_Condition);
   Load_File ("tests/corpus/4728_count_bad.yml", Load_Unknown_Condition);
   Load_File ("tests/corpus/4728_count_field.yml", Load_Unknown_Condition);
   Ada.Text_IO.Put_Line ("rejected: legacy count() aggregation");

   --  Loader rejections for malformed or out-of-subset patterns.
   Load_File ("tests/corpus/4728_re_paren.yml", Load_Bad_Value);
   Ada.Text_IO.Put_Line ("rejected: unbalanced paren");
   Load_File ("tests/corpus/4728_re_lazy.yml", Load_Bad_Value);
   Ada.Text_IO.Put_Line ("rejected: lazy quantifier");
   Load_File ("tests/corpus/4728_re_shorthand.yml",
              Load_Unsupported_Pattern);
   Ada.Text_IO.Put_Line ("rejected: out-of-subset escape");
   Load_File ("tests/corpus/4728_re_int.yml", Load_Bad_Value);
   Ada.Text_IO.Put_Line ("rejected: regex over integer");
   Load_File ("tests/corpus/4728_re_ints.yml", Load_Bad_Value);
   Ada.Text_IO.Put_Line ("rejected: regex integer list");
   Load_File ("tests/corpus/4728_re_mixed.yml", Load_Bad_Integer);
   Ada.Text_IO.Put_Line ("rejected: regex mixed list");
   Load_File ("tests/corpus/4728_fieldref_chain.yml",
              Load_Unsupported_Chain);
   Ada.Text_IO.Put_Line ("rejected: fieldref chain");
   Load_File ("tests/corpus/4728_fieldref_list.yml",
              Load_Unsupported_Chain);
   Ada.Text_IO.Put_Line ("rejected: fieldref list");
   Load_File ("tests/corpus/4728_expand_re.yml",
              Load_Unsupported_Chain);
   Ada.Text_IO.Put_Line ("rejected: expand regex chain");
   Load_File ("tests/corpus/4728_expand_bad.yml", Load_Bad_Value);
   Ada.Text_IO.Put_Line ("rejected: unterminated placeholder");

   Ada.Text_IO.Put_Line ("yaml_smoke: matched as expected");
end Yaml_Smoke;

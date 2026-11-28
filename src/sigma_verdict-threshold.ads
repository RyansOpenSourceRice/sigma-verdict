--  Copyright 2026 Ryan
--  SPDX-License-Identifier: Apache-2.0
--
--  Shared comparison vocabulary for correlation conditions.

package Sigma_Verdict.Threshold with SPARK_Mode is

   type Kind is (Cmp_GT, Cmp_GTE, Cmp_LT, Cmp_LTE, Cmp_EQ, Cmp_NEQ);

   function Holds (C : Kind; Value : Natural; Limit : Natural)
      return Boolean;
   --  Threshold test shared by event_count, value_count and the
   --  temporal variants.

end Sigma_Verdict.Threshold;

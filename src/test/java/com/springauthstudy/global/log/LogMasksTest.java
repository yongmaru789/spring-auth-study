package com.springauthstudy.global.log;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

class LogMasksTest {

    @Test
    void 이메일의_앞_두_글자와_도메인만_남긴다() {
        assertThat(LogMasks.email("user@example.com")).isEqualTo("us***@example.com");
        assertThat(LogMasks.email("a")).isEqualTo("a***");
    }

    @Test
    void 줄바꿈으로_가짜_로그_줄을_만들_수_없다() {
        assertThat(LogMasks.email("ab@x.com\r\nINFO fake\u2028line")).doesNotContain("\r", "\n", "\u2028");
    }
}

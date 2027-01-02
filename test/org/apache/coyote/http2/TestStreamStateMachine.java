/*
 *  Licensed to the Apache Software Foundation (ASF) under one or more
 *  contributor license agreements.  See the NOTICE file distributed with
 *  this work for additional information regarding copyright ownership.
 *  The ASF licenses this file to You under the Apache License, Version 2.0
 *  (the "License"); you may not use this file except in compliance with
 *  the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 */
package org.apache.coyote.http2;

import org.junit.Assert;
import org.junit.Test;

public class TestStreamStateMachine {

    private static final String CONNECTION_ID = "-1";
    private static final String STREAM_ID = "3";

    /*
     * RFC 9113 section 5.1: nothing other than PRIORITY may be sent on a stream that has been closed by a received
     * RST_STREAM so a reset must not be sent in response to one.
     */
    @Test
    public void sendResetAfterResetReceived() {
        StreamStateMachine state = new StreamStateMachine(CONNECTION_ID, STREAM_ID);

        state.receivedStartOfHeaders();
        state.receivedReset();

        Assert.assertFalse(state.sendReset());
    }


    @Test
    public void sendResetAfterResetSent() {
        StreamStateMachine state = new StreamStateMachine(CONNECTION_ID, STREAM_ID);

        state.receivedStartOfHeaders();

        // The first reset is sent. Any further reset is not.
        Assert.assertTrue(state.sendReset());
        Assert.assertFalse(state.sendReset());
    }


    @Test
    public void sendResetOnOpenStream() {
        StreamStateMachine state = new StreamStateMachine(CONNECTION_ID, STREAM_ID);

        state.receivedStartOfHeaders();

        Assert.assertTrue(state.sendReset());
    }
}

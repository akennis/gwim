// Copyright 2026 Albert Kennis. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package auth

import (
	"crypto/tls"
	"errors"
	"fmt"

	"github.com/akennis/gwim/internal/contract"
	"github.com/alexbrainman/sspi"
	"github.com/alexbrainman/sspi/kerberos"
)

type gssChannelBindings struct {
	InitiatorAddrType      uint32
	InitiatorAddressLen    uint32
	InitiatorAddressOffset uint32
	AcceptorAddrType       uint32
	AcceptorAddressLen     uint32
	AcceptorAddressOffset  uint32
	ApplicationDataLen     uint32
	ApplicationDataOffset  uint32
}

const (
	saslHeaderLen          = 4
	saslSecurityLayerIndex = 0
	saslMaxBufferSizeStart = 1
	saslMaxBufferSizeEnd   = 4
	saslSecurityLayerNone  = 1 // bit 0 (value 1) means "No security layer"
)

// GSSAPIClient is the client side of a SASL GSSAPI (Kerberos) bind, RFC 4752,
// made through Windows SSPI as the account this process runs as. Its three
// methods are the ones a SASL-capable protocol library drives; the method set
// matches the GSSAPIClient interface of github.com/go-ldap/ldap/v3.
//
// The tokens it produces carry the channel bindings of one TLS connection, and
// it selects no SASL security layer: the bind must be sent on that connection,
// which then protects everything after it. A client serves one bind at a time
// and is not safe for concurrent use.
type GSSAPIClient struct {
	cred            *sspi.Credentials
	clientCtx       *kerberos.ClientContext
	channelBindings []byte
}

// NewGSSAPIClient returns a client whose bind is tied to the TLS connection
// described by state, through that connection's server certificate. A state
// with no server certificate is refused: with no security layer and no TLS
// underneath, the session after the bind would be unprotected.
func NewGSSAPIClient(state tls.ConnectionState) (*GSSAPIClient, error) {
	if len(state.PeerCertificates) == 0 {
		return nil, errors.New("gwim: a GSSAPI client needs a TLS connection that presented a server certificate")
	}
	cbt, err := createChannelBindings(state.PeerCertificates[0])
	if err != nil {
		return nil, fmt.Errorf("failed to create channel bindings: %w", err)
	}
	contract.Ensure(len(cbt) > 0, "GSSAPI client built without channel bindings")
	return &GSSAPIClient{channelBindings: cbt}, nil
}

// InitSecContext produces the next Kerberos token for the service named by
// target, an SPN such as "ldap/dc01.corp.local". token is nil on the first
// call and the server's reply afterwards. The process's credentials are
// acquired on the first call and held until DeleteSecContext.
func (c *GSSAPIClient) InitSecContext(target string, token []byte) ([]byte, bool, error) {
	// A client not made by NewGSSAPIClient has no channel bindings, and its
	// bind - which selects no security layer - would protect nothing.
	if c == nil || len(c.channelBindings) == 0 {
		return nil, false, errors.New("gwim: a GSSAPI client must be created with NewGSSAPIClient")
	}
	sspiFlags := uint32(sspi.ISC_REQ_INTEGRITY | sspi.ISC_REQ_CONFIDENTIALITY | sspi.ISC_REQ_MUTUAL_AUTH |
		sspi.ISC_REQ_CONNECTION | sspi.ISC_REQ_REPLAY_DETECT | sspi.ISC_REQ_SEQUENCE_DETECT | sspi.ISC_REQ_EXTENDED_ERROR)

	if c.clientCtx == nil {
		if c.cred == nil {
			cred, err := kerberos.AcquireCurrentUserCredentials()
			if err != nil {
				return nil, false, fmt.Errorf("failed to acquire current user credentials: %w", err)
			}
			c.cred = cred
		}
		ctx, authDone, otoken, err := kerberos.NewClientContextWithChannelBindings(c.cred, target, sspiFlags, c.channelBindings)
		if err != nil {
			return nil, false, err
		}
		c.clientCtx = ctx
		return otoken, !authDone, nil
	}
	authDone, otoken, err := c.clientCtx.Update(token)
	return otoken, !authDone, err
}

// NegotiateSaslAuth answers the server's security-layer offer, the last step
// of the bind, choosing no security layer.
func (c *GSSAPIClient) NegotiateSaslAuth(token []byte, authzid string) ([]byte, error) {
	if c.clientCtx == nil {
		return nil, errors.New("gwim: NegotiateSaslAuth called before InitSecContext")
	}
	_, decrypted, err := c.clientCtx.DecryptMessage(token, 0)
	if err != nil {
		return nil, err
	}

	resp := make([]byte, saslHeaderLen+len(authzid))
	resp[saslSecurityLayerIndex] = saslSecurityLayerNone
	if len(decrypted) >= saslHeaderLen {
		copy(resp[saslMaxBufferSizeStart:saslMaxBufferSizeEnd], decrypted[saslMaxBufferSizeStart:saslMaxBufferSizeEnd])
	}
	if authzid != "" {
		copy(resp[saslHeaderLen:], []byte(authzid))
	}

	wrapped, err := c.clientCtx.EncryptMessage(resp, 0, 0)
	return wrapped, err
}

// DeleteSecContext releases the security context and the credentials. The
// protocol library calls it when the bind ends, whether or not it succeeded;
// calling it again is harmless.
func (c *GSSAPIClient) DeleteSecContext() error {
	var errs []error
	if c.clientCtx != nil {
		errs = append(errs, c.clientCtx.Release())
		c.clientCtx = nil
	}
	if c.cred != nil {
		errs = append(errs, c.cred.Release())
		c.cred = nil
	}
	return errors.Join(errs...)
}

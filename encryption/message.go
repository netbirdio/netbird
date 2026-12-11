package encryption

import (
	"errors"

	log "github.com/sirupsen/logrus"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	pb "google.golang.org/protobuf/proto"
)

// errNilMessage keeps the github.com/golang/protobuf behavior: its Marshal refused a nil
// message, while the v2 Marshal returns zero bytes and would ship an empty message.
var errNilMessage = errors.New("marshal nil message")

type Encrypter interface {
	EncryptMessage(remotePubKey wgtypes.Key, ourPrivateKey wgtypes.Key, message pb.Message) ([]byte, error)
}

type DefaultEncrypter struct{}

func (e DefaultEncrypter) EncryptMessage(remotePubKey wgtypes.Key, ourPrivateKey wgtypes.Key, message pb.Message) ([]byte, error) {
	return EncryptMessage(remotePubKey, ourPrivateKey, message)
}

// EncryptMessage encrypts a body of the given protobuf Message
func EncryptMessage(remotePubKey wgtypes.Key, ourPrivateKey wgtypes.Key, message pb.Message) ([]byte, error) {
	if message == nil || !message.ProtoReflect().IsValid() {
		return nil, errNilMessage
	}
	byteResp, err := pb.Marshal(message)
	if err != nil {
		log.Errorf("failed marshalling message %s: %v", pb.MessageName(message), err)
		return nil, err
	}

	encryptedBytes, err := Encrypt(byteResp, remotePubKey, ourPrivateKey)
	if err != nil {
		log.Errorf("failed encrypting message %s: %v", pb.MessageName(message), err)
		return nil, err
	}

	return encryptedBytes, nil
}

// DecryptMessage decrypts an encrypted message into given protobuf Message
func DecryptMessage(remotePubKey wgtypes.Key, ourPrivateKey wgtypes.Key, encryptedMessage []byte, message pb.Message) error {
	decrypted, err := Decrypt(encryptedMessage, remotePubKey, ourPrivateKey)
	if err != nil {
		log.Warnf("failed decrypting message %s from peer %s", pb.MessageName(message), remotePubKey.String())
		return err
	}

	err = pb.Unmarshal(decrypted, message)
	if err != nil {
		log.Warnf("failed unmarshalling message %s from peer %s", pb.MessageName(message), remotePubKey.String())
		return err
	}
	return nil
}

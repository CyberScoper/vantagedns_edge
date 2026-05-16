package server

import (
	"context"
	"crypto/tls"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"go.uber.org/zap"
)

// plainBindAllowed — гард для bind-адресов, на которых разрешено отдавать
// нешифрованный трафик (DoH plain-HTTP за nginx, например). Loopback и
// RFC1918 разрешены, всё остальное (включая ":443" без cert!) запрещаем.
func plainBindAllowed(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		return false
	}
	if strings.HasPrefix(host, "127.") || host == "localhost" || host == "::1" {
		return true
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	return ip.IsLoopback() || ip.IsPrivate()
}

// certReloader — горячая перезагрузка X509 keypair'а из файла.
//
// SECURITY: без этого механизма DoT/DoQ держат cert, загруженный на старте,
// и после ротации (LetsEncrypt каждые 60 дней) edge продолжает отдавать
// expired-cert до ручного рестарта. Клиенты получают TLS handshake error
// и фолбэк на plain DNS — потеря privacy. С reloader'ом мы каждые ~60
// секунд проверяем mtime файла и перечитываем без рестарта процесса.
//
// reloadFailures — счётчик подряд-неудачных reload'ов. Если cert удалён
// или ключ повреждён, мы НЕ подменяем рабочий cert (продолжаем отдавать
// последний валидный), и логируем ошибку. Это компромисс: лучше отдавать
// old cert, который клиент примет, чем падать на handshake.
type certReloader struct {
	certPath string
	keyPath  string
	logger   *zap.Logger
	cert     atomic.Pointer[tls.Certificate]
	lastMod  atomic.Int64
}

func newCertReloader(certPath, keyPath string, logger *zap.Logger) (*certReloader, error) {
	cr := &certReloader{certPath: certPath, keyPath: keyPath, logger: logger}
	if err := cr.reload(); err != nil {
		return nil, err
	}
	return cr, nil
}

func (cr *certReloader) reload() error {
	cert, err := tls.LoadX509KeyPair(cr.certPath, cr.keyPath)
	if err != nil {
		return err
	}
	cr.cert.Store(&cert)
	if st, err := os.Stat(cr.certPath); err == nil {
		cr.lastMod.Store(st.ModTime().Unix())
	}
	return nil
}

// getCertificate — для tls.Config.GetCertificate. Каждый handshake берёт
// текущий указатель — после reload'а новые соединения сразу используют
// свежий cert, старые — продолжают на старом до закрытия.
func (cr *certReloader) getCertificate(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
	return cr.cert.Load(), nil
}

// watch — раз в minute проверяет mtime cert-файла; если изменился —
// перечитывает. Запускается фоновой горутиной на старте listener'а.
func (cr *certReloader) watch(ctx context.Context) {
	t := time.NewTicker(60 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			st, err := os.Stat(cr.certPath)
			if err != nil {
				cr.logger.Warn("cert stat failed (keeping old cert)",
					zap.String("path", cr.certPath), zap.Error(err))
				continue
			}
			if st.ModTime().Unix() == cr.lastMod.Load() {
				continue
			}
			if err := cr.reload(); err != nil {
				cr.logger.Error("cert reload failed (keeping old cert)",
					zap.String("path", cr.certPath), zap.Error(err))
				continue
			}
			cr.logger.Info("TLS cert reloaded",
				zap.String("path", cr.certPath))
		}
	}
}

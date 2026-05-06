// Package sync — SSE streaming client (push-mode sync).
//
// Альтернатива poll-режиму: edge подписывается на /api/edge/sync/stream,
// получает событие profile_changed и сразу делает FetchOne для конкретного
// config_id. Это убирает 30s polling lag при изменении профиля.
//
// Если SSE-стрим падает — exponential backoff и retry. Poll-loop продолжает
// работать параллельно как fallback (паранойя: если SSE долго молчит,
// poll всё равно пересинхронизирует).
package sync

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"go.uber.org/zap"
)

type streamEvent struct {
	ConfigID string `json:"config_id"`
	Action   string `json:"action"` // "upsert" | "delete"
}

// RunStream — блокирующий streaming-loop. Запускается параллельно с Run().
// Прекращается при ctx.Done(). На любой ошибке retry с backoff 1→5→30s.
func (c *Client) RunStream(ctx context.Context) {
	if c.cfg.ControlPlaneURL == "" {
		return
	}
	url := c.cfg.ControlPlaneURL + "/api/edge/sync/stream"
	backoffs := []time.Duration{1 * time.Second, 5 * time.Second, 30 * time.Second}
	attempt := 0

	c.logger.Info("config sync stream started", zap.String("url", url))

	for {
		select {
		case <-ctx.Done():
			return
		default:
		}

		err := c.streamOnce(ctx, url)
		if err != nil && ctx.Err() == nil {
			wait := backoffs[attempt]
			if attempt < len(backoffs)-1 {
				attempt++
			}
			c.logger.Warn("sync stream error, retrying", zap.Error(err), zap.Duration("backoff", wait))
			select {
			case <-time.After(wait):
			case <-ctx.Done():
				return
			}
		} else {
			attempt = 0
		}
	}
}

func (c *Client) streamOnce(ctx context.Context, url string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("Cache-Control", "no-cache")
	if c.cfg.SharedToken != "" {
		req.Header.Set("X-Edge-Token", c.cfg.SharedToken)
	}

	// Отдельный клиент с long timeout (стрим живёт долго).
	streamClient := &http.Client{Timeout: 0}
	resp, err := streamClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	// SSE парсер: события разделяются "\n\n", внутри строки "event: X" и "data: Y".
	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	var event, data string

	for scanner.Scan() {
		line := scanner.Text()
		switch {
		case line == "":
			// конец события
			if event == "profile_changed" && data != "" {
				c.handleStreamEvent(ctx, data)
			}
			event, data = "", ""
		case strings.HasPrefix(line, "event:"):
			event = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
		case strings.HasPrefix(line, "data:"):
			d := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
			if data == "" {
				data = d
			} else {
				data = data + "\n" + d
			}
		case strings.HasPrefix(line, ":"):
			// комментарий / ping — игнорим
		}
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	return fmt.Errorf("stream closed by server")
}

func (c *Client) handleStreamEvent(ctx context.Context, payload string) {
	var ev streamEvent
	if err := json.Unmarshal([]byte(payload), &ev); err != nil {
		c.logger.Warn("stream payload invalid", zap.String("payload", payload), zap.Error(err))
		return
	}
	if ev.ConfigID == "" {
		return
	}
	switch ev.Action {
	case "delete":
		c.store.Delete(ev.ConfigID)
		c.logger.Info("profile deleted via stream", zap.String("config_id", ev.ConfigID))
	case "upsert", "":
		// FetchOne загружает свежий snapshot и обновляет store.
		if err := c.syncOne(ctx, ev.ConfigID); err != nil {
			c.logger.Warn("stream-triggered fetch failed",
				zap.String("config_id", ev.ConfigID),
				zap.Error(err))
		} else {
			c.logger.Info("profile updated via stream", zap.String("config_id", ev.ConfigID))
		}
	}
}

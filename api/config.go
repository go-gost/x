package api

import (
	"bytes"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/go-gost/core/observer/stats"
	"github.com/go-gost/x/config"
	"github.com/go-gost/x/registry"
	"github.com/go-gost/x/service"
)

type serviceStatus interface {
	Status() *service.Status
}

func fillServiceStatus(svc *config.ServiceConfig) {
	s := registry.ServiceRegistry().Get(svc.Name)
	ss, ok := s.(serviceStatus)
	if ok && ss != nil {
		status := ss.Status()
		svc.Status = &config.ServiceStatus{
			CreateTime: status.CreateTime().Unix(),
			State:      string(status.State()),
		}
		if st := status.Stats(); st != nil {
			svc.Status.Stats = &config.ServiceStats{
				TotalConns:   st.Get(stats.KindTotalConns),
				CurrentConns: st.Get(stats.KindCurrentConns),
				TotalErrs:    st.Get(stats.KindTotalErrs),
				InputBytes:   st.Get(stats.KindInputBytes),
				OutputBytes:  st.Get(stats.KindOutputBytes),
			}
		}
		var stopped bool
		for _, qname := range svc.Quotas {
			lim := registry.QuotaLimiterRegistry().Get(qname)
			if lim == nil {
				continue
			}
			qs := lim.Snapshot()
			if qs.Blocked {
				stopped = true
			}
			svc.Status.Quotas = append(svc.Status.Quotas, config.ServiceQuota{
				Name:      qname,
				Used:      qs.Used,
				Limit:     qs.Limit,
				StartsAt:  qs.StartsAtUnix,
				ExpiresAt: qs.ExpiresAtUnix,
				Active:    qs.Active,
				Expired:   qs.Expired,
				Blocked:   qs.Blocked,
				Direction: qs.Direction,
			})
		}
		svc.Status.StoppedByLimit = stopped
		for _, ev := range status.Events() {
			if !ev.Time.IsZero() {
				svc.Status.Events = append(svc.Status.Events, config.ServiceEvent{
					Time: ev.Time.Unix(),
					Msg:  ev.Message,
				})
			}
		}
	}
}

// swagger:parameters getConfigRequest
type getConfigRequest struct {
	// output format, one of yaml|json, default is json.
	// in: query
	Format string `form:"format" json:"format"`
}

// successful operation.
// swagger:response getConfigResponse
type getConfigResponse struct {
	Config *config.Config
}

func getConfig(ctx *gin.Context) {
	// swagger:route GET /config Config getConfigRequest
	//
	// Get current config.
	//
	//     Security:
	//       basicAuth: []
	//
	//     Responses:
	//       200: getConfigResponse

	var req getConfigRequest
	ctx.ShouldBindQuery(&req)

	config.OnUpdate(func(c *config.Config) error {
		for _, svc := range c.Services {
			if svc == nil {
				continue
			}
			fillServiceStatus(svc)
		}
		return nil
	})
	var resp getConfigResponse
	resp.Config = config.Global()

	buf := &bytes.Buffer{}
	switch req.Format {
	case "yaml":
	default:
		req.Format = "json"
	}

	resp.Config.Write(buf, req.Format)

	contentType := "application/json"
	if req.Format == "yaml" {
		contentType = "text/x-yaml"
	}

	ctx.Data(http.StatusOK, contentType, buf.Bytes())
}

// swagger:parameters saveConfigRequest
type saveConfigRequest struct {
	// output format, one of yaml|json, default is derived from the file extension.
	// in: query
	Format string `form:"format" json:"format"`
	// file path, default is the loaded config file, or gost.yaml|gost.json in
	// the current working directory when no config file was loaded.
	// in: query
	Path string `form:"path" json:"path"`
}

// successful operation.
// swagger:response saveConfigResponse
type saveConfigResponse struct {
	Data Response
}

func saveConfig(ctx *gin.Context) {
	// swagger:route POST /config Config saveConfigRequest
	//
	// Save current config to file (gost.yaml or gost.json).
	//
	//     Security:
	//       basicAuth: []
	//
	//     Responses:
	//       200: saveConfigResponse

	var req saveConfigRequest
	ctx.ShouldBindQuery(&req)

	file := req.Path
	if file == "" {
		// Default to the config file that was loaded (via -C), falling back to
		// the current working directory when the config came from elsewhere.
		file = config.ConfigFile()
	}
	if file == "" {
		file = "gost.yaml"
		if req.Format == "json" {
			file = "gost.json"
		}
	}
	// Never let an implicit save overwrite a template that was loaded with
	// environment variable expansion: its ${NAME} placeholders would be
	// replaced by the expanded values (possibly secrets).
	if req.Path == "" && config.IsTemplateFile(file) {
		writeError(ctx, &Error{
			statusCode: http.StatusConflict,
			Code:       ErrCodeSaveConfigFailed,
			Msg:        fmt.Sprintf("refusing to overwrite %s: it was loaded as a template with environment variable expansion; pass ?path= to save elsewhere", file),
		})
		return
	}
	switch strings.ToLower(req.Format) {
	case "json":
		req.Format = "json"
	case "yaml":
		req.Format = "yaml"
	default:
		// Derive the format from the file extension so a loaded JSON config
		// is saved back as JSON (ReadFile forces format from extension).
		if strings.ToLower(filepath.Ext(file)) == ".json" {
			req.Format = "json"
		} else {
			req.Format = "yaml"
		}
	}

	f, err := os.Create(file)
	if err != nil {
		writeError(ctx, &Error{
			statusCode: http.StatusInternalServerError,
			Code:       ErrCodeSaveConfigFailed,
			Msg:        fmt.Sprintf("create file: %s", err.Error()),
		})
		return
	}
	defer f.Close()

	if err := config.Global().Write(f, req.Format); err != nil {
		writeError(ctx, &Error{
			statusCode: http.StatusInternalServerError,
			Code:       ErrCodeSaveConfigFailed,
			Msg:        fmt.Sprintf("save config: %s", err.Error()),
		})
		return
	}

	ctx.JSON(http.StatusOK, Response{
		Msg: "OK",
	})
}

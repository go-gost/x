package api

import (
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/go-gost/x/config"
	parser "github.com/go-gost/x/config/parsing/admission"
	"github.com/go-gost/x/dashboard"
	"github.com/go-gost/x/registry"
)

// swagger:parameters getAdmissionListRequest
type getAdmissionListRequest struct {
}

// successful operation.
// swagger:response getAdmissionListResponse
type getAdmissionListResponse struct {
	// in: body
	Data admissionList
}

type admissionList struct {
	Count int                       `json:"count"`
	List  []*config.AdmissionConfig `json:"list"`
}

func getAdmissionList(ctx *gin.Context) {
	// swagger:route GET /config/admissions Admission getAdmissionListRequest
	//
	// Get admission list.
	//
	//     Security:
	//       basicAuth: []
	//
	//     Responses:
	//       200: getAdmissionListResponse

	var req getAdmissionListRequest
	ctx.ShouldBindQuery(&req)

	list := config.Global().Admissions

	var resp getAdmissionListResponse
	resp.Data = admissionList{
		Count: len(list),
		List:  list,
	}

	ctx.JSON(http.StatusOK, Response{
		Data: resp.Data,
	})
}

// swagger:parameters getAdmissionRequest
type getAdmissionRequest struct {
	// in: path
	// required: true
	Admission string `uri:"admission" json:"admission"`
}

// successful operation.
// swagger:response getAdmissionResponse
type getAdmissionResponse struct {
	// in: body
	Data *config.AdmissionConfig
}

func getAdmission(ctx *gin.Context) {
	// swagger:route GET /config/admissions/{admission} Admission getAdmissionRequest
	//
	// Get admission.
	//
	//     Security:
	//       basicAuth: []
	//
	//     Responses:
	//       200: getAdmissionResponse

	var req getAdmissionRequest
	ctx.ShouldBindUri(&req)

	var resp getAdmissionResponse

	for _, admission := range config.Global().Admissions {
		if admission == nil {
			continue
		}
		if admission.Name == req.Admission {
			resp.Data = admission
		}
	}

	ctx.JSON(http.StatusOK, Response{
		Data: resp.Data,
	})
}

// swagger:parameters createAdmissionRequest
type createAdmissionRequest struct {
	// in: body
	Data config.AdmissionConfig `json:"data"`
}

// successful operation.
// swagger:response createAdmissionResponse
type createAdmissionResponse struct {
	Data Response
}

func createAdmission(ctx *gin.Context) {
	// swagger:route POST /config/admissions Admission createAdmissionRequest
	//
	// Create a new admission, the name of admission must be unique in admission list.
	//
	//     Security:
	//       basicAuth: []
	//
	//     Responses:
	//       200: createAdmissionResponse

	var req createAdmissionRequest
	if err := ctx.ShouldBindJSON(&req.Data); err != nil {
		writeError(ctx, NewError(http.StatusBadRequest, ErrCodeInvalid, err.Error()))
		return
	}

	name := strings.TrimSpace(req.Data.Name)
	if name == "" {
		writeError(ctx, NewError(http.StatusBadRequest, ErrCodeInvalid, "admission name is required"))
		return
	}
	req.Data.Name = name

	if registry.AdmissionRegistry().IsRegistered(name) {
		writeError(ctx, NewError(http.StatusBadRequest, ErrCodeDup, fmt.Sprintf("admission %s already exists", name)))
		return
	}

	if !registerAdmission(ctx, &req.Data, false) {
		return
	}

	config.OnUpdate(func(c *config.Config) error {
		c.Admissions = append(c.Admissions, &req.Data)
		return nil
	})

	ctx.JSON(http.StatusOK, Response{
		Msg: "OK",
	})
}

// swagger:parameters updateAdmissionRequest
type updateAdmissionRequest struct {
	// in: path
	// required: true
	Admission string `uri:"admission" json:"admission"`
	// in: body
	Data config.AdmissionConfig `json:"data"`
}

// successful operation.
// swagger:response updateAdmissionResponse
type updateAdmissionResponse struct {
	Data Response
}

func updateAdmission(ctx *gin.Context) {
	// swagger:route PUT /config/admissions/{admission} Admission updateAdmissionRequest
	//
	// Update admission by name, the admission must already exist.
	//
	//     Security:
	//       basicAuth: []
	//
	//     Responses:
	//       200: updateAdmissionResponse

	var req updateAdmissionRequest
	ctx.ShouldBindUri(&req)
	if err := ctx.ShouldBindJSON(&req.Data); err != nil {
		writeError(ctx, NewError(http.StatusBadRequest, ErrCodeInvalid, err.Error()))
		return
	}

	name := strings.TrimSpace(req.Admission)

	if !registry.AdmissionRegistry().IsRegistered(name) {
		writeError(ctx, NewError(http.StatusBadRequest, ErrCodeNotFound, fmt.Sprintf("admission %s not found", name)))
		return
	}

	req.Data.Name = name

	if !registerAdmission(ctx, &req.Data, true) {
		return
	}

	config.OnUpdate(func(c *config.Config) error {
		for i := range c.Admissions {
			if c.Admissions[i].Name == name {
				c.Admissions[i] = &req.Data
				break
			}
		}
		return nil
	})

	ctx.JSON(http.StatusOK, Response{
		Msg: "OK",
	})
}

// Resolve the check before replacing a working rule. If another request wins
// the registration race, stop the unused controller's background work.
func registerAdmission(ctx *gin.Context, cfg *config.AdmissionConfig, replace bool) bool {
	v, err := parser.ParseAdmissionWithError(cfg)
	if err != nil {
		writeError(ctx, NewError(http.StatusBadRequest, ErrCodeInvalid, err.Error()))
		return false
	}
	r := registry.AdmissionRegistry()
	if replace {
		r.Unregister(cfg.Name)
	}
	if err := r.Register(cfg.Name, dashboard.WrapAdmission(cfg.Name, v)); err != nil {
		if closer, ok := v.(io.Closer); ok {
			closer.Close()
		}
		writeError(ctx, NewError(http.StatusBadRequest, ErrCodeDup, fmt.Sprintf("admission %s already exists", cfg.Name)))
		return false
	}
	return true
}

// swagger:parameters deleteAdmissionRequest
type deleteAdmissionRequest struct {
	// in: path
	// required: true
	Admission string `uri:"admission" json:"admission"`
}

// successful operation.
// swagger:response deleteAdmissionResponse
type deleteAdmissionResponse struct {
	Data Response
}

func deleteAdmission(ctx *gin.Context) {
	// swagger:route DELETE /config/admissions/{admission} Admission deleteAdmissionRequest
	//
	// Delete admission by name.
	//
	//     Security:
	//       basicAuth: []
	//
	//     Responses:
	//       200: deleteAdmissionResponse

	var req deleteAdmissionRequest
	ctx.ShouldBindUri(&req)

	name := strings.TrimSpace(req.Admission)

	if !registry.AdmissionRegistry().IsRegistered(name) {
		writeError(ctx, NewError(http.StatusBadRequest, ErrCodeNotFound, fmt.Sprintf("admission %s not found", name)))
		return
	}
	registry.AdmissionRegistry().Unregister(name)

	config.OnUpdate(func(c *config.Config) error {
		admissiones := c.Admissions
		c.Admissions = nil
		for _, s := range admissiones {
			if s.Name == name {
				continue
			}
			c.Admissions = append(c.Admissions, s)
		}
		return nil
	})

	ctx.JSON(http.StatusOK, Response{
		Msg: "OK",
	})
}
